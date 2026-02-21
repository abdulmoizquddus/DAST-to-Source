import json

class ASTAugmenter:
    """
    Augment AST with additional semantic information
    """
    
    def __init__(self):
        self.symbols = {}  # Symbol table
        self.taint_sources = set()  # User input sources
        self.functions = {}  # Function definitions
        self.current_scope = []
    
    def augment(self, ast_node, parent=None):
        """
        Recursively augment AST nodes
        
        Returns: Augmented node
        """
        augmented_node = ast_node.copy()
        node_type = ast_node['type']
        
        # Add parent reference
        augmented_node['parent'] = parent['id'] if parent else None
        
        # Add unique ID
        augmented_node['id'] = id(ast_node)
        
        # Augment based on node type
        if node_type in ['function_declaration', 'function', 'method_definition']:
            self.augment_function(augmented_node, ast_node)
        
        elif node_type in ['variable_declaration', 'lexical_declaration']:
            self.augment_variable(augmented_node, ast_node)
        
        elif node_type == 'identifier':
            self.augment_identifier(augmented_node, ast_node)
        
        elif node_type == 'call_expression':
            self.augment_call(augmented_node, ast_node)
        
        elif node_type in ['binary_expression', 'template_string']:
            self.augment_expression(augmented_node, ast_node)
        
        # Recurse through children
        if 'children' in ast_node:
            augmented_node['children'] = [
                self.augment(child, augmented_node) 
                for child in ast_node['children']
            ]
        
        return augmented_node
    
    def augment_function(self, augmented, original):
        """Add function metadata"""
        # Get function name
        func_name = self.get_function_name(original)
        
        # Calculate complexity
        complexity = self.calculate_complexity(original)
        
        # Find parameters
        params = self.extract_parameters(original)
        
        augmented['semantics'] = {
            'name': func_name,
            'parameters': params,
            'complexity': complexity,
            'scope': list(self.current_scope),
            'startLine': original['start']['row'] + 1,
            'endLine': original['end']['row'] + 1,
            'linesOfCode': original['end']['row'] - original['start']['row'] + 1
        }
        
        # Save function definition
        self.functions[func_name] = augmented['semantics']
        
        # Enter function scope
        self.current_scope.append(func_name)
        
        return augmented
    
    def augment_variable(self, augmented, original):
        """Add variable metadata"""
        var_name = self.get_variable_name(original)
        
        if var_name:
            # Check if this is user input
            is_tainted = self.is_user_input(original)
            
            augmented['semantics'] = {
                'name': var_name,
                'scope': list(self.current_scope),
                'tainted': is_tainted,
                'declarationType': original['type'],
                'line': original['start']['row'] + 1
            }
            
            # Add to symbol table
            self.symbols[var_name] = augmented['semantics']
            
            if is_tainted:
                self.taint_sources.add(var_name)
    
    def augment_identifier(self, augmented, original):
        """Resolve identifier to declaration"""
        name = original.get('text', '')
        
        if name in self.symbols:
            augmented['semantics'] = {
                'resolvedTo': self.symbols[name],
                'tainted': name in self.taint_sources
            }
    
    def augment_call(self, augmented, original):
        """Add call information"""
        func_name = self.get_called_function_name(original)
        
        # Check if calling dangerous function
        dangerous_funcs = ['eval', 'exec', 'system', 'shell_exec']
        is_dangerous = any(d in func_name for d in dangerous_funcs)
        
        # Check if database call
        db_funcs = ['query', 'execute', 'findOne', 'findAll']
        is_db_call = any(d in func_name for d in db_funcs)
        
        # Check if arguments are tainted
        tainted_args = self.check_tainted_arguments(original)
        
        augmented['semantics'] = {
            'functionName': func_name,
            'isDangerous': is_dangerous,
            'isDatabaseCall': is_db_call,
            'taintedArguments': tainted_args,
            'line': original['start']['row'] + 1
        }
        
        # Security warning
        if is_db_call and tainted_args:
            augmented['securityWarning'] = {
                'type': 'SQL_INJECTION',
                'severity': 'CRITICAL',
                'message': f'Tainted data passed to database call: {func_name}'
            }
        
        if is_dangerous and tainted_args:
            augmented['securityWarning'] = {
                'type': 'CODE_INJECTION',
                'severity': 'CRITICAL',
                'message': f'Tainted data passed to dangerous function: {func_name}'
            }
    
    def augment_expression(self, augmented, original):
        """Check for taint propagation in expressions"""
        text = original.get('text', '')
        
        # Check if expression uses tainted variables
        uses_tainted = any(taint in text for taint in self.taint_sources)
        
        if uses_tainted:
            augmented['semantics'] = {
                'tainted': True,
                'taintSources': [t for t in self.taint_sources if t in text]
            }
    
    def is_user_input(self, node):
        """Check if variable is assigned from user input"""
        text = node.get('text', '')
        
        # Common user input patterns
        input_patterns = [
            'req.body', 'req.params', 'req.query', 'req.cookies',
            '$_GET', '$_POST', '$_REQUEST', '$_COOKIE',
            'request.form', 'request.args', 'input('
        ]
        
        return any(pattern in text for pattern in input_patterns)
    
    def calculate_complexity(self, node):
        """Calculate cyclomatic complexity"""
        complexity = 1
        
        def count_branches(n):
            nonlocal complexity
            if n['type'] in ['if_statement', 'while_statement', 'for_statement', 
                           'case_statement', 'catch_clause']:
                complexity += 1
            
            for child in n.get('children', []):
                count_branches(child)
        
        count_branches(node)
        return complexity
    
    def get_function_name(self, node):
        """Extract function name"""
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'property_identifier']:
                return child.get('text', 'anonymous')
        return 'anonymous'
    
    def get_variable_name(self, node):
        """Extract variable name"""
        for child in node.get('children', []):
            if child['type'] in ['variable_declarator']:
                for subchild in child.get('children', []):
                    if subchild['type'] == 'identifier':
                        return subchild.get('text')
        return None
    
    def get_called_function_name(self, node):
        """Extract called function name"""
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'member_expression']:
                return child.get('text', '')[:50]
        return ''
    
    def extract_parameters(self, node):
        """Extract function parameters"""
        params = []
        for child in node.get('children', []):
            if child['type'] in ['formal_parameters', 'parameters']:
                for param in child.get('children', []):
                    if param['type'] in ['identifier', 'required_parameter']:
                        params.append(param.get('text', ''))
        return params
    
    def check_tainted_arguments(self, node):
        """Check if any arguments are tainted"""
        tainted = []
        for child in node.get('children', []):
            if child['type'] == 'arguments':
                text = child.get('text', '')
                for taint_source in self.taint_sources:
                    if taint_source in text:
                        tainted.append(taint_source)
        return tainted


def augment_ast_from_json(json_file, output_file='augmented_ast.json'):
    """
    Load AST from JSON, augment it, and save
    """
    print(f"Loading AST from {json_file}...")
    
    with open(json_file, 'r', encoding='utf-8') as f:
        asts = json.load(f)
    
    augmented_asts = {}
    augmenter = ASTAugmenter()
    
    print(f"Augmenting {len(asts)} files...\n")
    
    for filepath, data in asts.items():
        print(f"Processing: {filepath}")
        
        # Get AST
        if isinstance(data, dict) and 'ast' in data:
            ast = data['ast']
        else:
            ast = data
        
        # Augment
        augmented = augmenter.augment(ast)
        
        # Store
        augmented_asts[filepath] = {
            'original': data,
            'augmented': augmented,
            'symbols': augmenter.symbols,
            'functions': augmenter.functions,
            'taintSources': list(augmenter.taint_sources)
        }
    
    # Save
    print(f"\nSaving augmented ASTs to {output_file}...")
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(augmented_asts, f, indent=2)
    
    print(f"✅ Augmented ASTs saved!")
    print(f"\nStatistics:")
    print(f"  Files processed: {len(augmented_asts)}")
    print(f"  Total symbols: {len(augmenter.symbols)}")
    print(f"  Total functions: {len(augmenter.functions)}")
    print(f"  Taint sources: {len(augmenter.taint_sources)}")


if __name__ == "__main__":
    import sys
    
    json_file = 'juice_shop_asts.json'
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    
    augment_ast_from_json(json_file)