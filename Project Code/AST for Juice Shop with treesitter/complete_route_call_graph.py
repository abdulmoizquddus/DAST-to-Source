import json
import os
import re

class CompleteRouteCallGraph:
    """
    Complete solution: Extract routes + call graph + query system
    """
    
    def __init__(self):
        self.routes = []
        self.functions = {}
        self.call_relationships = []
        self.current_function = None
        self.current_file = None
        # Map routes to handler functions
        self.route_to_handler = {}
    
    def extract_from_ast_json(self, json_file):
        """Extract everything from AST JSON"""
        
        print(f"Loading ASTs from {json_file}...")
        with open(json_file, 'r', encoding='utf-8') as f:
            asts = json.load(f)
        
        print(f"Found {len(asts)} files\n")
        print("Extracting routes and call graph...\n")
        
        for filepath, data in asts.items():
            self.current_file = filepath
            
            # Get AST
            if isinstance(data, dict) and 'ast' in data:
                ast = data['ast']
            else:
                ast = data
            
            # Extract routes
            file_routes = self.search_for_routes(ast, filepath)
            self.routes.extend(file_routes)
            
            # Extract call graph
            self.visit(ast)
        
        print(f"✅ Found {len(self.routes)} routes")
        print(f"✅ Found {len(self.functions)} functions")
        print(f"✅ Found {len(self.call_relationships)} calls\n")
    
    def search_for_routes(self, node, filepath, routes=None):
        """Recursively search for route definitions"""
        if routes is None:
            routes = []
        
        # Get node text
        text = node.get('text', '')[:500]
        
        # Check for common route patterns
        if node['type'] == 'call_expression':
            # Express.js style: app.get('/path', ...)
            if '.get(' in text or '.post(' in text or '.put(' in text or '.delete(' in text or '.patch(' in text:
                route_info = self.extract_route_info(node, filepath)
                if route_info:
                    routes.append(route_info)
                    
                    # Create handler function entry
                    handler_func_name = f"[{route_info['method']} {route_info['path']}]"
                    self.functions[handler_func_name] = {
                        'file': filepath,
                        'line': route_info['line'],
                        'calls': [],
                        'type': 'route_handler',
                        'route_info': route_info
                    }
                    
                    # Map route to handler
                    route_key = f"{route_info['method']} {route_info['path']}"
                    self.route_to_handler[route_key] = handler_func_name
        
        # Recurse
        for child in node.get('children', []):
            self.search_for_routes(child, filepath, routes)
        
        return routes
    
    def extract_route_info(self, node, filepath):
        """Extract route information from a call expression node"""
        text = node.get('text', '')[:500]
        
        # Determine method
        method = None
        for m in ['get', 'post', 'put', 'delete', 'patch']:
            if f'.{m}(' in text:
                method = m.upper()
                break
        
        if not method:
            return None
        
        # Extract path from arguments
        path = None
        handler = None
        
        for child in node.get('children', []):
            if child['type'] == 'arguments':
                args = child.get('children', [])
                
                for arg in args:
                    # First string is usually the path
                    if arg['type'] == 'string' and not path:
                        path = arg.get('text', '').strip('"\'')
                    
                    # Handler could be identifier or arrow function
                    elif arg['type'] in ['identifier', 'arrow_function', 'function_expression']:
                        handler = arg.get('text', '')[:50]
        
        if path:
            return {
                'method': method,
                'path': path,
                'handler': handler,
                'file': filepath,
                'line': node['start']['row'] + 1,
                'full_text': text
            }
        
        return None
    
    def visit(self, node):
        """Visit AST nodes to build call graph"""
        node_type = node['type']
        
        # Function definition
        if node_type in ['function_declaration', 'function', 'method_definition']:
            self.visit_function(node)
        
        # Variable declaration with function
        elif node_type in ['lexical_declaration', 'variable_declaration']:
            self.visit_variable_declaration(node)
        
        # Function call
        elif node_type in ['call_expression', 'function_call_expression']:
            self.visit_call(node)
        
        # Recurse
        for child in node.get('children', []):
            self.visit(child)
    
    def visit_function(self, node):
        """Visit function definition"""
        func_name = self.get_function_name(node)
        
        if func_name and func_name != 'anonymous':
            self.functions[func_name] = {
                'file': self.current_file,
                'line': node['start']['row'] + 1,
                'calls': [],
                'type': 'named_function'
            }
            
            # Set context
            prev = self.current_function
            self.current_function = func_name
            
            # Visit body
            for child in node.get('children', []):
                self.visit(child)
            
            self.current_function = prev
    
    def visit_variable_declaration(self, node):
        """Visit variable declaration (might be a function)"""
        var_name = None
        func_node = None
        
        for child in node.get('children', []):
            if child['type'] == 'variable_declarator':
                for subchild in child.get('children', []):
                    if subchild['type'] == 'identifier':
                        var_name = subchild.get('text')
                    elif subchild['type'] in ['arrow_function', 'function_expression', 'function']:
                        func_node = subchild
        
        if var_name and func_node:
            self.functions[var_name] = {
                'file': self.current_file,
                'line': func_node['start']['row'] + 1,
                'calls': [],
                'type': 'const_function'
            }
            
            # Set context and visit
            prev = self.current_function
            self.current_function = var_name
            
            for child in func_node.get('children', []):
                self.visit(child)
            
            self.current_function = prev
    
    def visit_call(self, node):
        """Visit function call"""
        if not self.current_function:
            return
        
        callee = self.get_called_function(node)
        
        if callee:
            self.call_relationships.append({
                'caller': self.current_function,
                'callee': callee,
                'file': self.current_file,
                'line': node['start']['row'] + 1
            })
            
            if self.current_function in self.functions:
                if callee not in self.functions[self.current_function]['calls']:
                    self.functions[self.current_function]['calls'].append(callee)
    
    def get_function_name(self, node):
        """Get function name"""
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'property_identifier']:
                return child.get('text', 'anonymous')
        return 'anonymous'
    
    def get_called_function(self, node):
        """Get called function name"""
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'name']:
                return child.get('text', '')
            elif child['type'] in ['member_expression', 'scoped_identifier']:
                return child.get('text', '')[:50]
        return None
    
    def find_route(self, route_pattern):
        """Find routes matching pattern"""
        matches = []
        
        for route in self.routes:
            route_key = f"{route['method']} {route['path']}"
            
            if route_pattern in route_key or route_pattern in route['path']:
                matches.append(route)
        
        return matches
    
    def get_route_handler(self, route_pattern):
        """Get handler function for a route"""
        matches = self.find_route(route_pattern)
        
        if not matches:
            return None
        
        # Return first match
        route = matches[0]
        route_key = f"{route['method']} {route['path']}"
        
        return self.route_to_handler.get(route_key)
    
    def get_all_called_functions(self, function_name, max_depth=10):
        """Get all functions called (recursively)"""
        all_functions = []
        visited = set()
        
        def collect(func, depth=0):
            if depth > max_depth or func in visited:
                return
            
            visited.add(func)
            
            if func in self.functions:
                callees = self.functions[func].get('calls', [])
                
                for callee in callees:
                    all_functions.append({
                        'name': callee,
                        'depth': depth + 1,
                        'location': self.get_function_location(callee)
                    })
                    collect(callee, depth + 1)
        
        collect(function_name)
        return all_functions
    
    def get_function_location(self, func_name):
        """Get location of a function"""
        if func_name in self.functions:
            return {
                'file': self.functions[func_name]['file'],
                'line': self.functions[func_name]['line']
            }
        return {'file': 'unknown', 'line': 0}
    
    def analyze_route(self, route_pattern):
        """Complete analysis of a route"""
        print(f"\n{'='*80}")
        print(f"ROUTE ANALYSIS: {route_pattern}")
        print(f"{'='*80}\n")
        
        # Find matching routes
        matches = self.find_route(route_pattern)
        
        if not matches:
            print(f"❌ No routes found matching: {route_pattern}\n")
            print("Available routes containing this pattern:")
            
            for route in self.routes:
                if route_pattern.lower() in route['path'].lower():
                    print(f"  {route['method']} {route['path']}")
            
            return
        
        print(f"✅ Found {len(matches)} matching route(s):\n")
        
        for route in matches:
            print(f"{route['method']} {route['path']}")
            print(f"  File: {os.path.basename(route['file'])}:{route['line']}")
            print(f"  Handler: {route['handler']}")
            
            # Get handler function name
            route_key = f"{route['method']} {route['path']}"
            handler_func = self.route_to_handler.get(route_key)
            
            if handler_func:
                print(f"\n  Functions called by this route:")
                
                called_funcs = self.get_all_called_functions(handler_func)
                
                if called_funcs:
                    for func_info in called_funcs[:20]:  # Limit to 20
                        indent = "    " * func_info['depth']
                        print(f"{indent}→ {func_info['name']} ({os.path.basename(func_info['location']['file'])}:{func_info['location']['line']})")
                else:
                    print("    (no function calls found)")
            
            print()
    
    def save_json(self, output_file='../Filebase/complete_call_graph.json'):
        """Save everything to JSON"""
        data = {
            'routes': self.routes,
            'route_to_handler': self.route_to_handler,
            'functions': self.functions,
            'calls': self.call_relationships,
            'statistics': {
                'total_routes': len(self.routes),
                'total_functions': len(self.functions),
                'total_calls': len(self.call_relationships)
            }
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        
        print(f"✅ Saved to {output_file}")


def main():
    import sys
    
    ast_file = '../Filebase/juice_shop_asts.json'
    
    # Extract
    extractor = CompleteRouteCallGraph()
    extractor.extract_from_ast_json(ast_file)
    
    # Save
    extractor.save_json()
    
    # If route pattern provided, analyze it
    if len(sys.argv) > 1:
        route_pattern = sys.argv[1]
        extractor.analyze_route(route_pattern)
    else:
        # Show sample routes
        print("Sample routes found:")
        for route in extractor.routes[:10]:
            print(f"  {route['method']:6} {route['path']}")
        
        print(f"\n... and {len(extractor.routes) - 10} more")
        print("\nUsage: python complete_route_call_graph.py '/api/Feedbacks'")


if __name__ == "__main__":
    main()