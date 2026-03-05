import json
import os

class CallGraphExtractor:
    """
    Extract call graph: which functions call which functions
    """
    def __init__(self):
        self.functions = {}      # function_name -> {file, line, calls}
        self.call_relationships = []  # (caller, callee, file, line)
        self.current_function = None
        self.current_file = None
    
    def extract_from_json(self, json_file):
        """Extract call graph from AST JSON"""
        
        print(f"Loading ASTs from {json_file}...")
        with open(json_file, 'r', encoding='utf-8') as f:
            asts = json.load(f)
        
        print(f"Found {len(asts)} files\n")
        print("Extracting call graph...\n")
        
        for filepath, data in asts.items():
            self.current_file = filepath
            
            # Get AST
            if isinstance(data, dict) and 'ast' in data:
                ast = data['ast']
            else:
                ast = data
            
            # Extract
            self.visit(ast)
        
        print(f"✅ Extraction complete!\n")
    
    def visit(self, node):
        """Recursively visit AST nodes"""
        node_type = node['type']
        
        # Found a function definition
        if node_type in ['function_declaration', 'function', 'method_definition', 
                        'arrow_function', 'function_expression']:
            self.visit_function_definition(node)
        
        # Found a function call
        elif node_type in ['call_expression', 'function_call_expression']:
            self.visit_function_call(node)
        
        # Recurse through children
        for child in node.get('children', []):
            self.visit(child)
    
    def visit_function_definition(self, node):
        """Handle function definition"""
        func_name = self.get_function_name(node)
        line = node['start']['row'] + 1
        
        # Save function info
        if func_name not in self.functions:
            self.functions[func_name] = {
                'file': self.current_file,
                'line': line,
                'calls': []
            }
        
        # Set context for calls inside this function
        prev_function = self.current_function
        self.current_function = func_name
        
        # Visit function body
        for child in node.get('children', []):
            self.visit(child)
        
        # Restore context
        self.current_function = prev_function
    
    def visit_function_call(self, node):
        """Handle function call"""
        if not self.current_function:
            return
        
        callee = self.get_called_function_name(node)
        line = node['start']['row'] + 1
        
        if callee:
            # Record the call relationship
            self.call_relationships.append({
                'caller': self.current_function,
                'callee': callee,
                'file': self.current_file,
                'line': line
            })
            
            # Add to caller's call list
            if self.current_function in self.functions:
                if callee not in self.functions[self.current_function]['calls']:
                    self.functions[self.current_function]['calls'].append(callee)
    
    def get_function_name(self, node):
        """Extract function name from function node"""
        # Try to find identifier
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'property_identifier']:
                return child.get('text', 'anonymous')
        
        # Check if it's a variable assignment: const myFunc = () => {}
        text = node.get('text', '')[:100]
        if 'const ' in text or 'let ' in text or 'var ' in text:
            parts = text.split('=')[0].strip().split()
            if len(parts) >= 2:
                return parts[-1]
        
        return 'anonymous'
    
    def get_called_function_name(self, node):
        """Extract called function name from call expression"""
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'name']:
                return child.get('text', '')
            elif child['type'] in ['member_expression', 'scoped_identifier']:
                # Handle obj.method() or module.function()
                return child.get('text', '')[:50]
        return None
    
    def print_report(self):
        """Print call graph report"""
        print(f"\n{'='*80}")
        print("CALL GRAPH REPORT")
        print(f"{'='*80}\n")
        
        print(f"📊 Statistics:")
        print(f"   Functions defined: {len(self.functions)}")
        print(f"   Function calls: {len(self.call_relationships)}")
        print(f"{'='*80}\n")
        
        # Group by caller
        print("🔗 Call Relationships:\n")
        
        callers = {}
        for rel in self.call_relationships:
            caller = rel['caller']
            if caller not in callers:
                callers[caller] = []
            callers[caller].append(rel)
        
        for caller in sorted(callers.keys()):
            calls = callers[caller]
            print(f"📍 {caller}() calls:")
            
            # Group by callee to show unique calls
            unique_callees = {}
            for call in calls:
                callee = call['callee']
                if callee not in unique_callees:
                    unique_callees[callee] = []
                unique_callees[callee].append(call['line'])
            
            for callee in sorted(unique_callees.keys()):
                lines = unique_callees[callee]
                line_str = f"line {lines[0]}" if len(lines) == 1 else f"lines {', '.join(map(str, lines))}"
                print(f"   → {callee}() [{line_str}]")
            
            print()
    
    def save_json(self, output_file='call_graph.json'):
        """Save call graph to JSON"""
        data = {
            'functions': self.functions,
            'calls': self.call_relationships,
            'statistics': {
                'total_functions': len(self.functions),
                'total_calls': len(self.call_relationships)
            }
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        
        print(f"✅ Call graph saved to {output_file}")
    
    def save_dot(self, output_file='call_graph.dot'):
        """Save call graph as Graphviz DOT format for visualization"""
        # Initialize DOT format graph with left-to-right layout
        dot = ['digraph CallGraph {']
        dot.append('  rankdir=LR;')  # Left-to-right graph layout
        dot.append('  node [shape=box, style=rounded];')  # Style nodes as rounded boxes
        dot.append('')

        # Add function nodes to the graph
        for func_name, info in self.functions.items():
            # Escape quotes in function names to prevent DOT syntax errors
            label = func_name.replace('"', '\\"')
            # Get just the filename (not full path) for cleaner labels
            filename = os.path.basename(info['file'])
            # Create node with label showing function name, file, and line number
            dot.append(f'  "{func_name}" [label="{label}\\n{filename}:{info["line"]}"];')

        dot.append('')

        # Add directed edges representing function calls (remove duplicate edges)
        edges_seen = set()  # Track edges we've already added to avoid duplicates
        for rel in self.call_relationships:
            caller = rel['caller']
            callee = rel['callee']
            edge = (caller, callee)  # Create tuple to track unique caller->callee relationships

            # Only add edge if we haven't seen this exact caller->callee pair before
            if edge not in edges_seen:
                edges_seen.add(edge)
                # Create arrow from caller to callee (function calls callee)
                dot.append(f'  "{caller}" -> "{callee}";')

        dot.append('}')  # Close graph definition

        # Write the DOT format graph to file
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write('\n'.join(dot))

        print(f"✅ Call graph (DOT) saved to {output_file}")
        # Provide helpful command to convert DOT to PNG visualization
        print(f"   Visualize: dot -Tpng {output_file} -o call_graph.png")
    
    def save_csv(self, output_file='call_graph.csv'):
        """Save call graph as CSV"""
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("Caller,Callee,File,Line\n")
            for rel in self.call_relationships:
                f.write(f'"{rel["caller"]}","{rel["callee"]}","{rel["file"]}",{rel["line"]}\n')
        
        print(f"✅ Call graph (CSV) saved to {output_file}")
    
    def find_function_calls(self, function_name):
        """Find all calls to a specific function"""
        results = []
        for rel in self.call_relationships:
            if function_name.lower() in rel['callee'].lower():
                results.append(rel)
        return results
    
    def find_callers(self, function_name):
        """Find all functions that call a specific function"""
        callers = set()
        for rel in self.call_relationships:
            if function_name.lower() in rel['callee'].lower():
                callers.add(rel['caller'])
        return list(callers)
    
    def find_callees(self, function_name):
        """Find all functions called by a specific function"""
        if function_name in self.functions:
            return self.functions[function_name]['calls']
        return []
    
    def get_call_chain(self, from_func, to_func, max_depth=5):
        """Find call chain from one function to another"""
        def find_paths(current, target, visited, path, depth):
            if depth > max_depth:
                return []
            
            if current == target:
                return [path + [current]]
            
            if current in visited:
                return []
            
            visited.add(current)
            paths = []
            
            callees = self.find_callees(current)
            for callee in callees:
                sub_paths = find_paths(callee, target, visited.copy(), path + [current], depth + 1)
                paths.extend(sub_paths)
            
            return paths
        
        return find_paths(from_func, to_func, set(), [], 0)


def main():
    import sys
    
    # Parse arguments
    json_file = 'juice_shop_asts.json'
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    
    # Extract call graph
    extractor = CallGraphExtractor()
    extractor.extract_from_json(json_file)
    
    # Print report
    extractor.print_report()
    
    # Save outputs
    extractor.save_json('call_graph.json')
    extractor.save_dot('call_graph.dot')
    extractor.save_csv('call_graph.csv')
    
    print(f"\n{'='*80}")
    print("📁 Output Files:")
    print("   call_graph.json - Full call graph data")
    print("   call_graph.dot  - Graphviz visualization")
    print("   call_graph.csv  - Spreadsheet format")
    print(f"{'='*80}\n")
    
    # Example queries
    print("💡 Example Queries:")
    print("   Who calls 'authenticate'?")
    callers = extractor.find_callers('authenticate')
    if callers:
        for caller in callers[:5]:
            print(f"      - {caller}()")
    else:
        print("      (none found)")
    
    print("\n   What does 'login' call?")
    callees = extractor.find_callees('login')
    if callees:
        for callee in callees[:5]:
            print(f"      - {callee}()")
    else:
        print("      (none found)")
    
    print(f"\n{'='*80}\n")


if __name__ == "__main__":
    main()