import json
import os
import re

class ImprovedCallGraphExtractor:
    """
    Enhanced call graph extractor with better function name resolution
    """
    
    def __init__(self):
        self.functions = {}
        self.call_relationships = []
        self.current_function = None
        self.current_file = None
        self.context_stack = []  # Stack to track nested contexts
    
    def extract_from_json(self, json_file):
        """Extract call graph from AST JSON"""
        
        print(f"Loading ASTs from {json_file}...")
        with open(json_file, 'r', encoding='utf-8') as f:
            asts = json.load(f)
        
        print(f"Found {len(asts)} files\n")
        print("Extracting call graph with improved naming...\n")
        
        for filepath, data in asts.items():
            self.current_file = filepath
            
            # Get AST
            if isinstance(data, dict) and 'ast' in data:
                ast = data['ast']
            else:
                ast = data
            
            # Extract with context tracking
            self.visit_with_context(ast, None)
        
        print(f"✅ Extraction complete!\n")
    
    def visit_with_context(self, node, parent_context):
        """Visit AST nodes while tracking context"""
        node_type = node['type']
        
        # Build context for this node
        current_context = self.build_context(node, parent_context)
        
        # Check for function definitions
        if node_type in ['function_declaration', 'function', 'method_definition']:
            self.visit_function_definition(node, current_context)
        
        # Check for arrow functions and function expressions
        elif node_type in ['arrow_function', 'function_expression']:
            self.visit_anonymous_function(node, current_context)
        
        # Check for variable declarations with functions
        elif node_type in ['variable_declarator', 'lexical_declaration']:
            self.visit_variable_with_function(node, current_context)
        
        # Check for function calls
        elif node_type in ['call_expression', 'function_call_expression']:
            self.visit_function_call(node)
        
        # Recurse with updated context
        for child in node.get('children', []):
            self.visit_with_context(child, current_context)
    
    def build_context(self, node, parent_context):
        """
        Build meaningful context for anonymous functions
        
        Examples:
        - Route handler: "GET /api/users"
        - Event handler: "onClick"
        - Array method: "users.map"
        - Callback: "setTimeout"
        """
        node_type = node['type']
        
        # Check if this is a route definition
        if node_type == 'call_expression':
            route_context = self.extract_route_context(node)
            if route_context:
                return route_context
        
        # Check if this is an array method
        if node_type == 'call_expression':
            array_context = self.extract_array_method_context(node)
            if array_context:
                return array_context
        
        # Check if this is an event handler
        event_context = self.extract_event_context(node, parent_context)
        if event_context:
            return event_context
        
        return parent_context
    
    def extract_route_context(self, node):
        """
        Extract route context from Express-style route definitions
        
        Examples:
        - app.get('/users', ...) → "GET /users"
        - router.post('/login', ...) → "POST /login"
        """
        text = node.get('text', '')[:200]
        
        # Check for route methods
        route_pattern = r'(app|router)\.(get|post|put|delete|patch|use|all)\s*\(\s*[\'"]([^\'"]+)[\'"]'
        match = re.search(route_pattern, text)
        
        if match:
            method = match.group(2).upper()
            path = match.group(3)
            return f"{method} {path}"
        
        return None
    
    def extract_array_method_context(self, node):
        """
        Extract array method context
        
        Examples:
        - users.map(...) → "users.map"
        - data.filter(...) → "data.filter"
        """
        # Look for member expression
        for child in node.get('children', []):
            if child['type'] == 'member_expression':
                text = child.get('text', '')
                # Extract just the method call part
                if '.' in text:
                    parts = text.split('.')
                    if len(parts) >= 2:
                        obj = parts[0]
                        method = parts[1].split('(')[0]
                        return f"{obj}.{method}"
        
        return None
    
    def extract_event_context(self, node, parent_context):
        """
        Extract event handler context
        
        Examples:
        - onClick={...} → "onClick"
        - addEventListener('click', ...) → "click event"
        """
        text = node.get('text', '')[:100]
        
        # Check for addEventListener
        if 'addEventListener' in text:
            event_match = re.search(r'addEventListener\s*\(\s*[\'"](\w+)[\'"]', text)
            if event_match:
                return f"{event_match.group(1)} event"
        
        # Check for React-style event handlers
        if parent_context and ('onClick' in str(parent_context) or 'onChange' in str(parent_context)):
            return parent_context
        
        return None
    
    def visit_function_definition(self, node, context):
        """Handle named function definitions"""
        func_name = self.get_function_name_from_node(node)
        line = node['start']['row'] + 1
        
        # Save function info
        if func_name and func_name != 'anonymous':
            self.functions[func_name] = {
                'file': self.current_file,
                'line': line,
                'calls': [],
                'type': 'named_function'
            }
            
            # Set context
            prev_function = self.current_function
            self.current_function = func_name
            
            # Visit body
            for child in node.get('children', []):
                self.visit_with_context(child, context)
            
            # Restore context
            self.current_function = prev_function
    
    def visit_anonymous_function(self, node, context):
        """Handle arrow functions and anonymous function expressions"""
        line = node['start']['row'] + 1
        
        # Create a meaningful name from context
        if context:
            func_name = f"[{context}]"
        else:
            # Try to infer from parent assignment
            func_name = self.infer_from_parent(node)
            if not func_name:
                func_name = f"anonymous@{line}"
        
        # Save function info
        self.functions[func_name] = {
            'file': self.current_file,
            'line': line,
            'calls': [],
            'type': 'anonymous_function',
            'context': context
        }
        
        # Set as current function
        prev_function = self.current_function
        self.current_function = func_name
        
        # Visit body
        for child in node.get('children', []):
            self.visit_with_context(child, context)
        
        # Restore context
        self.current_function = prev_function
    
    def visit_variable_with_function(self, node, context):
        """
        Handle variable declarations with function values
        
        Examples:
        - const searchUsers = () => {...}
        - const handler = function() {...}
        """
        # Find variable name
        var_name = None
        func_node = None
        
        for child in node.get('children', []):
            if child['type'] == 'identifier':
                var_name = child.get('text')
            elif child['type'] in ['arrow_function', 'function_expression', 'function']:
                func_node = child
        
        if var_name and func_node:
            line = func_node['start']['row'] + 1
            
            # Save function with variable name
            self.functions[var_name] = {
                'file': self.current_file,
                'line': line,
                'calls': [],
                'type': 'const_function'
            }
            
            # Set as current function
            prev_function = self.current_function
            self.current_function = var_name
            
            # Visit function body
            for child in func_node.get('children', []):
                self.visit_with_context(child, context)
            
            # Restore context
            self.current_function = prev_function
    
    def visit_function_call(self, node):
        """Handle function calls"""
        if not self.current_function:
            return
        
        callee = self.get_called_function_name(node)
        line = node['start']['row'] + 1
        
        if callee:
            # Record the call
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
    
    def get_function_name_from_node(self, node):
        """Extract function name from function node"""
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'property_identifier']:
                return child.get('text', 'anonymous')
        return 'anonymous'
    
    def get_called_function_name(self, node):
        """Extract called function name"""
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'name']:
                return child.get('text', '')
            elif child['type'] in ['member_expression', 'scoped_identifier']:
                return child.get('text', '')[:50]
        return None
    
    def infer_from_parent(self, node):
        """Try to infer function name from parent context"""
        # This is a simplified version
        # In a real implementation, you'd traverse up the AST
        return None
    
    def print_report(self):
        """Print improved call graph report"""
        print(f"\n{'='*80}")
        print("IMPROVED CALL GRAPH REPORT")
        print(f"{'='*80}\n")
        
        print(f"📊 Statistics:")
        print(f"   Functions defined: {len(self.functions)}")
        print(f"   Function calls: {len(self.call_relationships)}")
        
        # Count anonymous vs named
        named = sum(1 for f in self.functions.values() if f['type'] == 'named_function')
        anonymous = sum(1 for f in self.functions.values() if f['type'] == 'anonymous_function')
        const_func = sum(1 for f in self.functions.values() if f['type'] == 'const_function')
        
        print(f"   - Named functions: {named}")
        print(f"   - Const functions: {const_func}")
        print(f"   - Anonymous (with context): {anonymous}")
        print(f"{'='*80}\n")
        
        # Group by caller
        print("🔗 Call Relationships:\n")
        
        callers = {}
        for rel in self.call_relationships:
            caller = rel['caller']
            if caller not in callers:
                callers[caller] = []
            callers[caller].append(rel)
        
        # Show sample of named functions
        print("Named Functions:")
        count = 0
        for caller in sorted(callers.keys()):
            if not (caller.startswith('[') or caller.startswith('anonymous@')):
                if count < 10:
                    calls = callers[caller]
                    print(f"  📍 {caller}() calls:")
                    
                    unique_callees = {}
                    for call in calls:
                        callee = call['callee']
                        if callee not in unique_callees:
                            unique_callees[callee] = []
                        unique_callees[callee].append(call['line'])
                    
                    for callee in sorted(unique_callees.keys())[:5]:
                        lines = unique_callees[callee]
                        print(f"     → {callee}()")
                    
                    count += 1
        
        # Show sample of route handlers
        print("\nRoute Handlers:")
        count = 0
        for caller in sorted(callers.keys()):
            if caller.startswith('[') and ('GET' in caller or 'POST' in caller):
                if count < 10:
                    calls = callers[caller]
                    print(f"  📍 {caller} handler calls:")
                    
                    unique_callees = {}
                    for call in calls:
                        callee = call['callee']
                        if callee not in unique_callees:
                            unique_callees[callee] = []
                        unique_callees[callee].append(call['line'])
                    
                    for callee in sorted(unique_callees.keys())[:5]:
                        print(f"     → {callee}()")
                    
                    count += 1
    
    def save_json(self, output_file='improved_call_graph.json'):
        """Save improved call graph to JSON"""
        data = {
            'functions': self.functions,
            'calls': self.call_relationships,
            'statistics': {
                'total_functions': len(self.functions),
                'total_calls': len(self.call_relationships),
                'named_functions': sum(1 for f in self.functions.values() 
                                     if f['type'] == 'named_function'),
                'anonymous_functions': sum(1 for f in self.functions.values() 
                                         if f['type'] == 'anonymous_function'),
                'const_functions': sum(1 for f in self.functions.values() 
                                     if f['type'] == 'const_function')
            }
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        
        print(f"✅ Improved call graph saved to {output_file}")
    
    def save_dot(self, output_file='improved_call_graph.dot', max_nodes=100):
        """Save as Graphviz DOT with better labels"""
        dot = ['digraph ImprovedCallGraph {']
        dot.append('  rankdir=LR;')
        dot.append('  node [shape=box, style=rounded];')
        dot.append('')
        
        # Color nodes by type
        colors = {
            'named_function': 'lightblue',
            'const_function': 'lightgreen',
            'anonymous_function': 'lightyellow'
        }
        
        # Add nodes (limit for readability)
        node_count = 0
        for func_name, info in self.functions.items():
            if node_count >= max_nodes:
                break
            
            label = func_name.replace('"', '\\"')
            color = colors.get(info['type'], 'white')
            filename = os.path.basename(info['file'])
            
            dot.append(f'  "{func_name}" [label="{label}\\n{filename}:{info["line"]}", fillcolor="{color}", style="filled"];')
            node_count += 1
        
        dot.append('')
        
        # Add edges (remove duplicates, limit for readability)
        edges_seen = set()
        edge_count = 0
        for rel in self.call_relationships:
            if edge_count >= max_nodes * 2:
                break
            
            caller = rel['caller']
            callee = rel['callee']
            edge = (caller, callee)
            
            # Only include if both nodes are in the graph
            if caller in self.functions and edge not in edges_seen:
                edges_seen.add(edge)
                dot.append(f'  "{caller}" -> "{callee}";')
                edge_count += 1
        
        dot.append('}')
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write('\n'.join(dot))
        
        print(f"✅ Call graph (DOT) saved to {output_file}")
        print(f"   Note: Limited to {max_nodes} nodes for readability")
        print(f"   Visualize: dot -Tpng {output_file} -o improved_call_graph.png")


def main():
    import sys
    
    json_file = 'juice_shop_asts.json'
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    
    # Extract improved call graph
    extractor = ImprovedCallGraphExtractor()
    extractor.extract_from_json(json_file)
    
    # Print report
    extractor.print_report()
    
    # Save outputs
    extractor.save_json('../Filebase/improved_call_graph.json')
    extractor.save_dot('../Filebase/improved_call_graph.dot')
    
    print(f"\n{'='*80}")
    print("📁 Output Files:")
    print("   improved_call_graph.json - Full data")
    print("   improved_call_graph.dot  - Visualization")
    print(f"{'='*80}\n")


if __name__ == "__main__":
    main()
