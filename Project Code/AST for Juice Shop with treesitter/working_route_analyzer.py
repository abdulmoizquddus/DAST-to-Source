import json
import os

class WorkingRouteAnalyzer:
    """
    Analyzes routes and their inline handlers
    """
    
    def __init__(self):
        self.routes = []
        self.functions = {}
        self.call_relationships = []
        self.current_function = None
        self.current_file = None
        self.inside_route_handler = False
        self.current_route_key = None
    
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
            
            # Extract routes and their handlers
            self.visit(ast)
        
        print(f"✅ Found {len(self.routes)} routes")
        print(f"✅ Found {len(self.functions)} functions")
        print(f"✅ Found {len(self.call_relationships)} calls\n")
    
    def visit(self, node):
        """Visit AST nodes"""
        node_type = node['type']
        
        # Check if this is a route definition
        if node_type == 'call_expression':
            route_info = self.check_if_route(node)
            
            if route_info:
                # This is a route! Extract it and its handler
                self.routes.append(route_info)
                
                # Create route handler entry
                route_key = f"{route_info['method']} {route_info['path']}"
                handler_func_name = f"[{route_key}]"
                
                self.functions[handler_func_name] = {
                    'file': self.current_file,
                    'line': route_info['line'],
                    'calls': [],
                    'type': 'route_handler',
                    'route_info': route_info
                }
                
                # Set context to track calls inside this handler
                prev_function = self.current_function
                prev_route = self.current_route_key
                
                self.current_function = handler_func_name
                self.current_route_key = route_key
                self.inside_route_handler = True
                
                # Visit handler to find calls
                self.visit_handler(node)
                
                # Restore context
                self.current_function = prev_function
                self.current_route_key = prev_route
                self.inside_route_handler = False
                
                return  # Don't recurse normally, we handled it
        
        # Named function definition
        if node_type in ['function_declaration', 'function', 'method_definition']:
            self.visit_named_function(node)
            return
        
        # Variable with function
        if node_type in ['lexical_declaration', 'variable_declaration']:
            self.visit_variable_declaration(node)
            return
        
        # Function call (only if we're inside a function)
        if node_type in ['call_expression', 'function_call_expression']:
            if self.current_function:
                self.record_function_call(node)
        
        # Recurse
        for child in node.get('children', []):
            self.visit(child)
    
    def check_if_route(self, node):
        """Check if this call expression is a route definition"""
        text = node.get('text', '')[:500]
        
        # Check for route methods
        method = None
        for m in ['get', 'post', 'put', 'delete', 'patch']:
            if f'.{m}(' in text.lower():
                method = m.upper()
                break
        
        if not method:
            return None
        
        # Extract path and handler
        path = None
        handler_node = None
        
        for child in node.get('children', []):
            if child['type'] == 'arguments':
                args = [c for c in child.get('children', []) if c['type'] != ',' and c['type'] != '(' and c['type'] != ')']
                
                # First argument: path
                if len(args) > 0 and args[0]['type'] == 'string':
                    path = args[0].get('text', '').strip('"\'')
                
                # Second argument: handler
                if len(args) > 1:
                    handler_node = args[1]
        
        if path:
            handler_type = handler_node['type'] if handler_node else 'unknown'
            handler_preview = handler_node.get('text', '')[:50] if handler_node else 'None'
            
            return {
                'method': method,
                'path': path,
                'handler_node': handler_node,
                'handler_type': handler_type,
                'handler_preview': handler_preview,
                'file': self.current_file,
                'line': node['start']['row'] + 1
            }
        
        return None
    
    def visit_handler(self, route_node):
        """Visit the handler function of a route to find calls"""
        # Find the arguments node
        for child in route_node.get('children', []):
            if child['type'] == 'arguments':
                args = [c for c in child.get('children', []) if c['type'] not in [',', '(', ')']]
                
                # Second argument is the handler
                if len(args) > 1:
                    handler = args[1]
                    
                    # Visit handler to find function calls
                    self.visit_for_calls(handler)
    
    def visit_for_calls(self, node):
        """Visit node looking for function calls"""
        if node['type'] in ['call_expression', 'function_call_expression']:
            self.record_function_call(node)
        
        # Recurse
        for child in node.get('children', []):
            self.visit_for_calls(child)
    
    def record_function_call(self, node):
        """Record a function call"""
        if not self.current_function:
            return
        
        callee = self.get_called_function(node)
        
        if callee and callee != self.current_function:
            # Add to call relationships
            self.call_relationships.append({
                'caller': self.current_function,
                'callee': callee,
                'file': self.current_file,
                'line': node['start']['row'] + 1
            })
            
            # Add to function's call list
            if self.current_function in self.functions:
                if callee not in self.functions[self.current_function]['calls']:
                    self.functions[self.current_function]['calls'].append(callee)
    
    def visit_named_function(self, node):
        """Visit named function"""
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
                self.visit_for_calls(child)
            
            self.current_function = prev
    
    def visit_variable_declaration(self, node):
        """Visit variable declaration"""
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
            
            # Set context
            prev = self.current_function
            self.current_function = var_name
            
            # Visit function body
            for child in func_node.get('children', []):
                self.visit_for_calls(child)
            
            self.current_function = prev
    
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
    
    def find_routes(self, pattern):
        """Find routes matching pattern"""
        matches = []
        for route in self.routes:
            if pattern in route['path'] or pattern in f"{route['method']} {route['path']}":
                matches.append(route)
        return matches
    
    def analyze_route(self, route_pattern):
        """Analyze a specific route"""
        print(f"\n{'='*80}")
        print(f"ROUTE ANALYSIS: {route_pattern}")
        print(f"{'='*80}\n")
        
        matches = self.find_routes(route_pattern)
        
        if not matches:
            print(f"❌ No routes found matching: {route_pattern}\n")
            return
        
        print(f"✅ Found {len(matches)} matching route(s):\n")
        
        for route in matches:
            route_key = f"{route['method']} {route['path']}"
            handler_func = f"[{route_key}]"
            
            print(f"{route['method']} {route['path']}")
            print(f"  File: {os.path.basename(route['file'])}:{route['line']}")
            print(f"  Handler type: {route['handler_type']}")
            print(f"  Handler preview: {route['handler_preview']}")
            
            # Get function calls
            if handler_func in self.functions:
                calls = self.functions[handler_func]['calls']
                
                if calls:
                    print(f"\n  Direct function calls ({len(calls)}):")
                    for call in calls[:20]:
                        location = self.get_function_location(call)
                        print(f"    → {call} ({os.path.basename(location['file'])}:{location['line']})")
                    
                    # Get all nested calls
                    all_calls = self.get_all_nested_calls(handler_func)
                    if all_calls:
                        print(f"\n  All nested calls ({len(all_calls)} unique functions):")
                        for call in sorted(set(all_calls))[:30]:
                            print(f"    • {call}")
                else:
                    print(f"\n  (no function calls found)")
            else:
                print(f"\n  (handler not in functions dict)")
            
            print()
    
    def get_function_location(self, func_name):
        """Get location of function"""
        if func_name in self.functions:
            return {
                'file': self.functions[func_name]['file'],
                'line': self.functions[func_name]['line']
            }
        return {'file': 'unknown', 'line': 0}
    
    def get_all_nested_calls(self, func_name, max_depth=5):
        """Get all functions called recursively"""
        all_calls = []
        visited = set()
        
        def collect(name, depth=0):
            if depth > max_depth or name in visited:
                return
            
            visited.add(name)
            
            if name in self.functions:
                calls = self.functions[name].get('calls', [])
                for call in calls:
                    all_calls.append(call)
                    collect(call, depth + 1)
        
        collect(func_name)
        return all_calls
    
    def save_json(self, output_file='../Filebase/working_call_graph.json'):
        """Save to JSON"""
        data = {
            'routes': self.routes,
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
    
    analyzer = WorkingRouteAnalyzer()
    analyzer.extract_from_ast_json(ast_file)
    analyzer.save_json()
    
    if len(sys.argv) > 1:
        route_pattern = sys.argv[1]
        analyzer.analyze_route(route_pattern)
    else:
        print("\nSample routes:")
        for route in analyzer.routes[:10]:
            print(f"  {route['method']:6} {route['path']}")
        print(f"\n... and {len(analyzer.routes) - 10} more")
        print("\nUsage: python working_route_analyzer.py '/api/Feedbacks'")


if __name__ == "__main__":
    main()