import json
import os

class ExecutionPathExtractor:
    """
    Extract all code executed when an endpoint is called
    """
    
    def __init__(self, ast_json_file, call_graph_file):
        """Load ASTs and call graph"""
        
        print("Loading data...")
        
        # Load ASTs
        with open(ast_json_file, 'r', encoding='utf-8') as f:
            self.asts = json.load(f)
        
        # Load call graph
        with open(call_graph_file, 'r', encoding='utf-8') as f:
            self.call_graph = json.load(f)
        
        self.routes = self.call_graph['routes']
        self.functions = self.call_graph['functions']
        self.calls = self.call_graph['calls']
        
        print(f"✅ Loaded {len(self.asts)} ASTs")
        print(f"✅ Loaded {len(self.routes)} routes")
        print(f"✅ Loaded {len(self.functions)} functions\n")
    
    def find_route(self, endpoint_pattern):
        """Find route matching pattern"""
        matches = []
        for route in self.routes:
            route_str = f"{route['method']} {route['path']}"
            if endpoint_pattern in route_str or endpoint_pattern in route['path']:
                matches.append(route)
        return matches
    
    def get_source_code(self, filepath, start_line, end_line):
        """Get source code from file between lines"""
        try:
            # Normalize filepath
            filepath = filepath.replace('/', '\\')
            
            # Load file from AST or directly
            if filepath in self.asts:
                # Can't easily extract from AST, need original file
                pass
            
            # Try to load original source file
            source_path = os.path.join('..', 'Test Codebases', 'juice-shop-master', filepath)
            
            if not os.path.exists(source_path):
                # Try alternative path
                source_path = filepath
            
            if os.path.exists(source_path):
                with open(source_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
                
                # Extract lines (convert to 0-indexed)
                start_idx = max(0, start_line - 1)
                end_idx = min(len(lines), end_line)
                
                return ''.join(lines[start_idx:end_idx])
            else:
                return f"// Source file not found: {source_path}"
        
        except Exception as e:
            return f"// Error reading source: {e}"
    
    def extract_route_handler_code(self, route):
        """Extract the complete route handler definition"""
        filepath = route['file']
        line = route['line']
        
        # Get AST for this file
        ast = self.get_ast_for_file(filepath)
        if not ast:
            return None
        
        # Find the route definition node
        route_node = self.find_node_at_line(ast, line)
        if not route_node:
            return None
        
        # Extract all handlers from route definition
        handlers = self.extract_all_handlers(route_node)
        
        return handlers
    
    def get_ast_for_file(self, filepath):
        """Get AST for a file"""
        # Normalize path
        for key in self.asts.keys():
            if filepath in key or key in filepath:
                data = self.asts[key]
                if isinstance(data, dict) and 'ast' in data:
                    return data['ast']
                return data
        return None
    
    def find_node_at_line(self, ast, target_line):
        """Find AST node at specific line"""
        
        def search(node):
            node_line = node['start']['row'] + 1
            
            if node_line == target_line:
                return node
            
            for child in node.get('children', []):
                result = search(child)
                if result:
                    return result
            
            return None
        
        return search(ast)
    
    def extract_all_handlers(self, route_node):
        """Extract all handler functions from route definition"""
        handlers = []
        
        # Find arguments node
        for child in route_node.get('children', []):
            if child['type'] == 'arguments':
                args = [c for c in child.get('children', []) 
                       if c['type'] not in [',', '(', ')']]
                
                # Skip first argument (path string)
                handler_args = args[1:] if len(args) > 1 else []
                
                for i, handler in enumerate(handler_args):
                    handler_info = self.analyze_handler(handler, i + 1)
                    if handler_info:
                        handlers.append(handler_info)
        
        return handlers
    
    def analyze_handler(self, handler_node, position):
        """Analyze a handler node"""
        handler_type = handler_node['type']
        handler_code = handler_node.get('text', '')
        
        info = {
            'position': position,
            'type': handler_type,
            'code_preview': handler_code[:100],
            'full_code': handler_code,
            'line': handler_node['start']['row'] + 1,
            'function_calls': []
        }
        
        # If it's an inline function, extract calls
        if handler_type in ['arrow_function', 'function_expression']:
            info['is_inline'] = True
            info['function_calls'] = self.extract_calls_from_node(handler_node)
        
        # If it's a function reference, note it
        elif handler_type in ['call_expression', 'identifier']:
            info['is_inline'] = False
            info['function_reference'] = handler_code.strip()
            
            # Try to find this function's definition
            func_name = self.extract_function_name(handler_node)
            if func_name:
                info['function_calls'] = self.get_calls_for_function(func_name)
        
        return info
    
    def extract_calls_from_node(self, node):
        """Extract all function calls from a node"""
        calls = []
        
        def search(n):
            if n['type'] in ['call_expression', 'function_call_expression']:
                call_name = self.get_call_name(n)
                if call_name:
                    calls.append({
                        'name': call_name,
                        'line': n['start']['row'] + 1
                    })
            
            for child in n.get('children', []):
                search(child)
        
        search(node)
        return calls
    
    def get_call_name(self, call_node):
        """Get function name from call expression"""
        for child in call_node.get('children', []):
            if child['type'] in ['identifier', 'member_expression']:
                return child.get('text', '')[:50]
        return None
    
    def extract_function_name(self, node):
        """Extract function name from node"""
        if node['type'] == 'identifier':
            return node.get('text', '')
        elif node['type'] == 'call_expression':
            for child in node.get('children', []):
                if child['type'] in ['identifier', 'member_expression']:
                    return child.get('text', '')
        return None
    
    def get_calls_for_function(self, func_name):
        """Get all calls made by a function"""
        # Look in call graph
        for call in self.calls:
            if func_name in call['caller']:
                return [{'name': call['callee'], 'line': call['line']}]
        return []
    
    def trace_complete_execution(self, endpoint_pattern):
        """Trace complete execution path for an endpoint"""
        
        print(f"\n{'='*80}")
        print(f"COMPLETE EXECUTION PATH: {endpoint_pattern}")
        print(f"{'='*80}\n")
        
        # Find matching routes
        routes = self.find_route(endpoint_pattern)
        
        if not routes:
            print(f"❌ No routes found matching: {endpoint_pattern}")
            return
        
        # Analyze first match
        route = routes[0]
        route_str = f"{route['method']} {route['path']}"
        
        print(f"Route: {route_str}")
        print(f"File: {route['file']}:{route['line']}\n")
        
        # Extract all handlers
        handlers = self.extract_route_handler_code(route)
        
        if not handlers:
            print("❌ Could not extract handlers")
            return
        
        print(f"{'='*80}")
        print(f"MIDDLEWARE CHAIN ({len(handlers)} handlers)")
        print(f"{'='*80}\n")
        
        execution_path = []
        
        for i, handler in enumerate(handlers, 1):
            print(f"Handler #{i} (Line {handler['line']})")
            print(f"Type: {handler['type']}")
            print(f"-" * 80)
            
            if handler.get('is_inline'):
                print("CODE (inline):")
                print(handler['full_code'][:500])
                print()
                
                if handler['function_calls']:
                    print(f"Calls {len(handler['function_calls'])} function(s):")
                    for call in handler['function_calls']:
                        print(f"  → {call['name']} (line {call['line']})")
                        execution_path.append(call['name'])
            
            else:
                print(f"FUNCTION REFERENCE: {handler['function_reference']}")
                print()
                
                # Try to find this function's code
                func_name = handler.get('function_reference', '').split('(')[0]
                func_code = self.find_function_code(func_name)
                
                if func_code:
                    print("Function code:")
                    print(func_code[:500])
                    print()
                
                if handler['function_calls']:
                    print(f"This function calls:")
                    for call in handler['function_calls']:
                        print(f"  → {call['name']}")
                        execution_path.append(call['name'])
            
            print(f"\n{'='*80}\n")
        
        # Now trace deeper
        print(f"{'='*80}")
        print(f"COMPLETE EXECUTION PATH")
        print(f"{'='*80}\n")
        
        print("Functions called in order:")
        for func in execution_path:
            print(f"  → {func}")
            
            # Try to get this function's code
            func_code = self.find_function_code(func)
            if func_code:
                print(f"     Code preview: {func_code[:100]}...")
            print()
        
        # Save to file
        output = self.generate_execution_report(route_str, handlers, execution_path)
        
        output_file = f"../Filebase/execution_path_{endpoint_pattern.replace('/', '_')}.txt"
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(output)
        
        print(f"✅ Full report saved to: {output_file}")
    
    def find_function_code(self, func_name):
        """Find source code for a function"""
        # Clean function name
        func_name = func_name.strip().split('(')[0].split('.')[0]
        
        # Look in functions
        if func_name in self.functions:
            func_info = self.functions[func_name]
            filepath = func_info['file']
            line = func_info['line']
            
            # Try to get source code
            code = self.get_source_code(filepath, line, line + 50)
            return code
        
        return None
    
    def generate_execution_report(self, route, handlers, execution_path):
        """Generate text report"""
        report = []
        
        report.append("="*80)
        report.append(f"EXECUTION PATH REPORT: {route}")
        report.append("="*80)
        report.append("")
        
        report.append("MIDDLEWARE CHAIN:")
        report.append("")
        
        for i, handler in enumerate(handlers, 1):
            report.append(f"Handler #{i}:")
            report.append(f"  Type: {handler['type']}")
            report.append(f"  Line: {handler['line']}")
            report.append(f"  Code:")
            
            if handler.get('is_inline'):
                code_lines = handler['full_code'].split('\n')
                for line in code_lines[:20]:
                    report.append(f"    {line}")
            else:
                report.append(f"    {handler['function_reference']}")
            
            report.append("")
            
            if handler['function_calls']:
                report.append(f"  Calls:")
                for call in handler['function_calls']:
                    report.append(f"    → {call['name']}")
                report.append("")
        
        report.append("="*80)
        report.append("COMPLETE EXECUTION FLOW:")
        report.append("="*80)
        report.append("")
        
        for func in execution_path:
            report.append(f"→ {func}")
        
        report.append("")
        
        return '\n'.join(report)


def main():
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python extract_execution_path.py <endpoint>")
        print("\nExample:")
        print("  python extract_execution_path.py '/api/Feedbacks'")
        return
    
    endpoint = sys.argv[1]
    
    ast_file = '../Filebase/juice_shop_asts.json'
    call_graph_file = '../Filebase/working_call_graph.json'
    
    extractor = ExecutionPathExtractor(ast_file, call_graph_file)
    extractor.trace_complete_execution(endpoint)


if __name__ == "__main__":
    main()