import json
import os
import re

class FixedCallGraphExtractor:
    """
    Fixed call graph extractor with better route detection
    """
    
    def __init__(self):
        self.functions = {}
        self.call_relationships = []
        self.current_function = None
        self.current_file = None
        self.routes = []  # Store all routes separately
    
    def extract_from_json(self, json_file):
        """Extract call graph from AST JSON"""
        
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
            
            # Extract routes first
            self.extract_routes(ast)
            
            # Then extract call graph
            self.visit(ast)
        
        print(f"✅ Found {len(self.routes)} routes")
        print(f"✅ Found {len(self.functions)} functions")
        print(f"✅ Found {len(self.call_relationships)} calls\n")
    
    def extract_routes(self, node):
        """Extract all route definitions"""
        
        if node['type'] == 'call_expression':
            text = node.get('text', '')[:500]
            
            # Check for route methods
            for method in ['get', 'post', 'put', 'delete', 'patch', 'use', 'all']:
                if f'.{method}(' in text.lower():
                    route_info = self.parse_route(node, method.upper())
                    if route_info:
                        self.routes.append(route_info)
                        
                        # Also register as a function with route context
                        func_name = f"[{route_info['method']} {route_info['path']}]"
                        self.functions[func_name] = {
                            'file': self.current_file,
                            'line': node['start']['row'] + 1,
                            'calls': [],
                            'type': 'route_handler',
                            'route': route_info
                        }
        
        # Recurse
        for child in node.get('children', []):
            self.extract_routes(child)
    
    def parse_route(self, node, method):
        """Parse route from call expression"""
        path = None
        handler_name = None
        handler_node = None
        
        # Get arguments
        for child in node.get('children', []):
            if child['type'] == 'arguments':
                args = [c for c in child.get('children', []) if c['type'] != ',']
                
                # First argument should be the path (string)
                if len(args) > 0 and args[0]['type'] == 'string':
                    path = args[0].get('text', '').strip('"\'')
                
                # Second argument is the handler
                if len(args) > 1:
                    handler_node = args[1]
                    
                    if handler_node['type'] == 'identifier':
                        handler_name = handler_node.get('text', '')
                    elif handler_node['type'] in ['arrow_function', 'function_expression']:
                        handler_name = f"inline_handler"
        
        if path:
            return {
                'method': method,
                'path': path,
                'handler': handler_name,
                'handler_node': handler_node,
                'file': self.current_file,
                'line': node['start']['row'] + 1
            }
        
        return None
    
    def visit(self, node, parent_context=None):
        """Visit AST nodes"""
        node_type = node['type']
        
        # Function definition
        if node_type in ['function_declaration', 'function', 'method_definition']:
            self.visit_function(node)
        
        # Variable with function
        elif node_type in ['lexical_declaration', 'variable_declaration']:
            self.visit_variable_declaration(node)
        
        # Function call
        elif node_type in ['call_expression', 'function_call_expression']:
            self.visit_call(node)
        
        # Recurse
        for child in node.get('children', []):
            self.visit(child, parent_context)
    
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
    
    def save_json(self, output_file='../Filebase/fixed_call_graph.json'):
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
    
    def print_routes(self):
        """Print all routes found"""
        print(f"\n{'='*80}")
        print("ROUTES FOUND")
        print(f"{'='*80}\n")
        
        for route in sorted(self.routes, key=lambda r: r['path']):
            print(f"{route['method']:6} {route['path']}")
            print(f"       File: {os.path.basename(route['file'])}:{route['line']}")
            print(f"       Handler: {route['handler']}")
            print()


def main():
    import sys
    
    ast_file = '../Filebase/juice_shop_asts.json'
    if len(sys.argv) > 1:
        ast_file = sys.argv[1]
    
    extractor = FixedCallGraphExtractor()
    extractor.extract_from_json(ast_file)
    
    # Print routes
    extractor.print_routes()
    
    # Save
    extractor.save_json()
    
    print("\n✅ Done! Use this file with route_function_finder.py")


if __name__ == "__main__":
    main()