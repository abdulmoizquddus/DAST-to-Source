import json

class CallGraphExtractor:
    """
    Extract function call relationships from AST
    """
    
    def __init__(self):
        self.functions = {}  # function_name -> {file, line, ...}
        self.calls = []      # (caller, callee, line)
        self.current_function = None
    
    def extract(self, ast, filepath):
        """Extract call graph from AST"""
        self.current_file = filepath
        self.visit(ast)
    
    def visit(self, node):
        """Recursively visit AST nodes"""
        node_type = node['type']
        
        # Function definition
        if node_type in ['function_declaration', 'function', 'method_definition']:
            self.visit_function(node)
        
        # Function call
        elif node_type in ['call_expression', 'function_call_expression']:
            self.visit_call(node)
        
        # Recurse
        for child in node.get('children', []):
            self.visit(child)
    
    def visit_function(self, node):
        """Extract function definition"""
        # Get function name
        func_name = None
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'property_identifier']:
                func_name = child.get('text')
                break
        
        if not func_name:
            func_name = 'anonymous'
        
        # Save current function context
        prev_function = self.current_function
        self.current_function = func_name
        
        # Store function info
        self.functions[func_name] = {
            'file': self.current_file,
            'line': node['start']['row'] + 1,
            'defined': True
        }
        
        # Visit function body
        for child in node.get('children', []):
            self.visit(child)
        
        # Restore context
        self.current_function = prev_function
    
    def visit_call(self, node):
        """Extract function call"""
        # Get function being called
        callee = None
        
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'name']:
                callee = child.get('text')
                break
            elif child['type'] == 'member_expression':
                # Handle obj.method()
                callee = child.get('text', '')[:50]
                break
        
        if callee and self.current_function:
            self.calls.append({
                'caller': self.current_function,
                'callee': callee,
                'file': self.current_file,
                'line': node['start']['row'] + 1
            })
    
    def to_dict(self):
        """Export call graph"""
        return {
            'functions': self.functions,
            'calls': self.calls
        }
    
    def print_report(self):
        """Print call graph report"""
        print(f"\n{'='*80}")
        print("CALL GRAPH REPORT")
        print(f"{'='*80}\n")
        
        print(f"Functions defined: {len(self.functions)}")
        print(f"Function calls: {len(self.calls)}\n")
        
        # Group calls by caller
        by_caller = {}
        for call in self.calls:
            caller = call['caller']
            if caller not in by_caller:
                by_caller[caller] = []
            by_caller[caller].append(call)
        
        print("Function Call Relationships:\n")
        for caller, calls in sorted(by_caller.items()):
            print(f"{caller}() calls:")
            for call in calls:
                print(f"  → {call['callee']} (line {call['line']})")
            print()
    
    def to_dot(self, filename='call_graph.dot'):
        """Export to Graphviz DOT"""
        dot = ['digraph CallGraph {']
        dot.append('  rankdir=LR;')
        dot.append('  node [shape=box];')
        
        # Add function nodes
        for func_name, info in self.functions.items():
            label = f"{func_name}\\n{info['file']}:{info['line']}"
            dot.append(f'  "{func_name}" [label="{label}"];')
        
        # Add call edges
        for call in self.calls:
            dot.append(f'  "{call["caller"]}" -> "{call["callee"]}";')
        
        dot.append('}')
        
        with open(filename, 'w') as f:
            f.write('\n'.join(dot))
        
        print(f"✅ Call graph saved to {filename}")


def extract_call_graph_from_json(json_file):
    """Extract call graph from AST JSON"""
    
    with open(json_file, 'r', encoding='utf-8') as f:
        asts = json.load(f)
    
    extractor = CallGraphExtractor()
    
    for filepath, data in asts.items():
        # Handle both JSON formats
        if isinstance(data, dict) and 'ast' in data:
            ast = data['ast']
        else:
            ast = data
        
        extractor.extract(ast, filepath)
    
    # Save and print
    extractor.print_report()
    
    with open('call_graph.json', 'w') as f:
        json.dump(extractor.to_dict(), f, indent=2)
    
    extractor.to_dot('call_graph.dot')
    
    return extractor


if __name__ == "__main__":
    import sys
    
    json_file = 'juice_shop_asts.json'
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    
    extract_call_graph_from_json(json_file)