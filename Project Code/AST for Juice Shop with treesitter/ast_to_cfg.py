import json
import os

class ControlFlowGraph:
    """
    Build Control Flow Graph from AST
    """
    
    def __init__(self):
        self.nodes = []
        self.edges = []
        self.node_counter = 0
        self.functions_found = []
        
    def create_node(self, label, ast_node=None):
        """Create a new CFG node"""
        node_id = self.node_counter
        self.node_counter += 1
        
        node = {
            'id': node_id,
            'label': label,
            'type': ast_node['type'] if ast_node else 'basic',
            'line': ast_node['start']['row'] + 1 if ast_node else None,
            'code': ast_node.get('text', '')[:50] if ast_node else ''
        }
        
        self.nodes.append(node)
        return node_id
    
    def add_edge(self, from_id, to_id, label=''):
        """Add a control flow edge"""
        self.edges.append({
            'from': from_id,
            'to': to_id,
            'label': label
        })
    
    def find_and_build_functions(self, ast_node):
        """Find all functions in the AST and build CFG for each"""
        node_type = ast_node['type']
        
        # Check if this is a function
        if node_type in ['function_declaration', 'function', 'method_definition', 
                        'arrow_function', 'function_expression']:
            func_name = self.get_function_name(ast_node)
            self.functions_found.append(func_name)
            print(f"  Found function: {func_name} at line {ast_node['start']['row'] + 1}")
            self.build_function_cfg(ast_node)
        
        # Recurse through children
        for child in ast_node.get('children', []):
            self.find_and_build_functions(child)
    
    def get_function_name(self, ast_node):
        """Extract function name from function node"""
        # Try to find identifier
        for child in ast_node.get('children', []):
            if child['type'] in ['identifier', 'property_identifier']:
                return child.get('text', 'anonymous')
        
        # Check if it's assigned to a variable
        text = ast_node.get('text', '')[:100]
        if '=' in text:
            # Extract variable name from assignment
            parts = text.split('=')[0].strip().split()
            if parts:
                return parts[-1]
        
        return 'anonymous'
    
    def build_function_cfg(self, ast_node):
        """Build CFG for a single function"""
        func_name = self.get_function_name(ast_node)
        
        # Entry node
        entry = self.create_node(f"ENTRY: {func_name}", ast_node)
        
        # Exit node
        exit_node = self.create_node(f"EXIT: {func_name}")
        
        # Find function body
        body = None
        for child in ast_node.get('children', []):
            if child['type'] in ['statement_block', 'compound_statement']:
                body = child
                break
        
        if body:
            # Build CFG for body
            body_entry, body_exit = self.build_cfg(body, entry, exit_node)
            
            # Connect entry to body
            if body_entry and body_entry != entry:
                self.add_edge(entry, body_entry)
            else:
                self.add_edge(entry, exit_node)
            
            # Connect body to exit
            if body_exit and body_exit != exit_node:
                self.add_edge(body_exit, exit_node)
        else:
            # Empty function
            self.add_edge(entry, exit_node)
    
    def build_cfg(self, ast_node, entry_node=None, exit_node=None):
        """
        Build CFG for a code block
        
        Returns: (entry_node_id, exit_node_id)
        """
        node_type = ast_node['type']
        
        # If statement
        if node_type == 'if_statement':
            return self.build_if_cfg(ast_node, entry_node, exit_node)
        
        # While loop
        elif node_type == 'while_statement':
            return self.build_while_cfg(ast_node, entry_node, exit_node)
        
        # For loop
        elif node_type in ['for_statement', 'for_in_statement', 'for_of_statement']:
            return self.build_for_cfg(ast_node, entry_node, exit_node)
        
        # Return statement
        elif node_type == 'return_statement':
            return self.build_return_cfg(ast_node, exit_node)
        
        # Variable declaration with initialization
        elif node_type in ['lexical_declaration', 'variable_declaration']:
            node_id = self.create_node("Declaration", ast_node)
            return node_id, node_id
        
        # Expression statement
        elif node_type == 'expression_statement':
            node_id = self.create_node("Expression", ast_node)
            return node_id, node_id
        
        # Statement block
        elif node_type in ['statement_block', 'compound_statement']:
            return self.build_block_cfg(ast_node, entry_node, exit_node)
        
        # Try/catch
        elif node_type == 'try_statement':
            return self.build_try_cfg(ast_node, entry_node, exit_node)
        
        # Switch
        elif node_type == 'switch_statement':
            return self.build_switch_cfg(ast_node, entry_node, exit_node)
        
        # Default: create a node for this statement
        else:
            # Skip non-executable nodes
            if node_type in ['comment', 'import_statement', 'export_statement']:
                return entry_node, entry_node
            
            # For other nodes, process children
            for child in ast_node.get('children', []):
                return self.build_cfg(child, entry_node, exit_node)
            
            return entry_node, entry_node
    
    def build_block_cfg(self, ast_node, entry_node, exit_node):
        """Build CFG for a block of statements"""
        children = ast_node.get('children', [])
        
        # Filter executable statements
        executable = [c for c in children if c['type'] not in ['{', '}', 'comment']]
        
        if not executable:
            return entry_node, exit_node
        
        # Process statements sequentially
        current_entry = None
        current_exit = None
        
        for i, child in enumerate(executable):
            child_entry, child_exit = self.build_cfg(child, None, exit_node)
            
            if i == 0:
                # First statement
                current_entry = child_entry
                current_exit = child_exit
            else:
                # Connect previous to current
                if current_exit and child_entry:
                    self.add_edge(current_exit, child_entry)
                current_exit = child_exit
        
        return current_entry, current_exit
    
    def build_if_cfg(self, ast_node, entry_node, exit_node):
        """Build CFG for if statement"""
        condition_node = self.create_node("IF condition", ast_node)
        
        # Find condition, true branch, false branch
        true_branch = None
        false_branch = None
        
        for child in ast_node.get('children', []):
            if child['type'] in ['statement_block', 'compound_statement', 'expression_statement']:
                if not true_branch:
                    true_branch = child
                else:
                    false_branch = child
            elif child['type'] == 'else_clause':
                for subchild in child.get('children', []):
                    if subchild['type'] in ['statement_block', 'compound_statement', 'if_statement']:
                        false_branch = subchild
        
        # Merge point
        merge_node = self.create_node("Merge")
        
        # True branch
        if true_branch:
            true_entry, true_exit = self.build_cfg(true_branch, condition_node, merge_node)
            self.add_edge(condition_node, true_entry if true_entry else merge_node, "TRUE")
            if true_exit and true_exit != merge_node:
                self.add_edge(true_exit, merge_node)
        else:
            self.add_edge(condition_node, merge_node, "TRUE")
        
        # False branch
        if false_branch:
            false_entry, false_exit = self.build_cfg(false_branch, condition_node, merge_node)
            self.add_edge(condition_node, false_entry if false_entry else merge_node, "FALSE")
            if false_exit and false_exit != merge_node:
                self.add_edge(false_exit, merge_node)
        else:
            self.add_edge(condition_node, merge_node, "FALSE")
        
        return condition_node, merge_node
    
    def build_while_cfg(self, ast_node, entry_node, exit_node):
        """Build CFG for while loop"""
        condition_node = self.create_node("WHILE", ast_node)
        loop_exit = self.create_node("Loop Exit")
        
        # Find body
        body = None
        for child in ast_node.get('children', []):
            if child['type'] in ['statement_block', 'compound_statement']:
                body = child
                break
        
        if body:
            body_entry, body_exit = self.build_cfg(body, condition_node, loop_exit)
            self.add_edge(condition_node, body_entry if body_entry else loop_exit, "TRUE")
            if body_exit:
                self.add_edge(body_exit, condition_node, "LOOP")
        
        self.add_edge(condition_node, loop_exit, "FALSE")
        return condition_node, loop_exit
    
    def build_for_cfg(self, ast_node, entry_node, exit_node):
        """Build CFG for for loop"""
        return self.build_while_cfg(ast_node, entry_node, exit_node)
    
    def build_try_cfg(self, ast_node, entry_node, exit_node):
        """Build CFG for try/catch"""
        try_node = self.create_node("TRY", ast_node)
        merge_node = self.create_node("Try Merge")
        
        # Find try and catch blocks
        try_block = None
        catch_block = None
        
        for child in ast_node.get('children', []):
            if child['type'] == 'statement_block':
                try_block = child
            elif child['type'] == 'catch_clause':
                for subchild in child.get('children', []):
                    if subchild['type'] == 'statement_block':
                        catch_block = subchild
        
        # Try block
        if try_block:
            try_entry, try_exit = self.build_cfg(try_block, try_node, merge_node)
            self.add_edge(try_node, try_entry if try_entry else merge_node)
            if try_exit:
                self.add_edge(try_exit, merge_node)
        
        # Catch block
        if catch_block:
            catch_entry, catch_exit = self.build_cfg(catch_block, try_node, merge_node)
            self.add_edge(try_node, catch_entry if catch_entry else merge_node, "CATCH")
            if catch_exit:
                self.add_edge(catch_exit, merge_node)
        
        return try_node, merge_node
    
    def build_switch_cfg(self, ast_node, entry_node, exit_node):
        """Build CFG for switch statement"""
        switch_node = self.create_node("SWITCH", ast_node)
        merge_node = self.create_node("Switch Exit")
        
        # Just connect switch to exit for now (simplified)
        self.add_edge(switch_node, merge_node)
        
        return switch_node, merge_node
    
    def build_return_cfg(self, ast_node, exit_node):
        """Build CFG for return statement"""
        return_node = self.create_node("RETURN", ast_node)
        
        if exit_node:
            self.add_edge(return_node, exit_node)
        
        return return_node, None
    
    def to_dict(self):
        """Export CFG as dictionary"""
        return {
            'nodes': self.nodes,
            'edges': self.edges,
            'functions': self.functions_found
        }
    
    def to_dot(self, filename='cfg.dot'):
        """Export to Graphviz DOT"""
        dot = ['digraph CFG {']
        dot.append('  node [shape=box];')
        dot.append('  rankdir=TB;')
        
        for node in self.nodes:
            label = node['label']
            if node['line']:
                label += f"\\nLine {node['line']}"
            if node['code']:
                code = node['code'].replace('"', '\\"').replace('\n', '\\n')
                label += f"\\n{code}"
            dot.append(f'  {node["id"]} [label="{label}"];')
        
        for edge in self.edges:
            lbl = f' [label="{edge["label"]}"]' if edge['label'] else ''
            dot.append(f'  {edge["from"]} -> {edge["to"]}{lbl};')
        
        dot.append('}')
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write('\n'.join(dot))
        
        print(f"✅ CFG saved to {filename}")
        print(f"   Visualize: dot -Tpng {filename} -o cfg.png")


def build_cfg_from_ast_json(json_file, filepath=None):
    """Build CFG from AST JSON"""
    
    print(f"Loading ASTs from {json_file}...")
    with open(json_file, 'r', encoding='utf-8') as f:
        asts = json.load(f)
    
    print(f"Found {len(asts)} files\n")
    
    # Find file
    if filepath:
        filepath_normalized = filepath.replace('/', '\\')
        target_file = None
        
        for key in asts.keys():
            if filepath in key or filepath_normalized in key or os.path.basename(filepath) in key:
                target_file = key
                break
        
        if not target_file:
            print(f"❌ File not found: {filepath}")
            return None
    else:
        target_file = list(asts.keys())[0]
    
    print(f"Building CFG for: {target_file}\n")
    
    # Get AST
    data = asts[target_file]
    if isinstance(data, dict) and 'ast' in data:
        ast = data['ast']
    else:
        ast = data
    
    # Build CFG
    cfg = ControlFlowGraph()
    
    print("Searching for functions...")
    cfg.find_and_build_functions(ast)
    
    print(f"\nCFG Statistics:")
    print(f"  Functions found: {len(cfg.functions_found)}")
    print(f"  CFG Nodes: {len(cfg.nodes)}")
    print(f"  CFG Edges: {len(cfg.edges)}")
    
    if len(cfg.nodes) == 0:
        print(f"\n⚠️  No functions found in this file!")
    
    # Save
    cfg.to_dot('cfg.dot')
    
    with open('cfg.json', 'w', encoding='utf-8') as f:
        json.dump(cfg.to_dict(), f, indent=2)
    print(f"✅ CFG saved to cfg.json\n")
    
    return cfg


if __name__ == "__main__":
    import sys
    
    json_file = 'juice_shop_asts.json'
    target_file = None
    
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    if len(sys.argv) > 2:
        target_file = sys.argv[2]
    
    build_cfg_from_ast_json(json_file, target_file)