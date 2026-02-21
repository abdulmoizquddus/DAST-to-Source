from tree_sitter_languages import get_parser

typescript_parser = get_parser('typescript')

def explore_ast(filepath):
    with open(filepath, 'rb') as f:
        code = f.read()
    
    tree = typescript_parser.parse(code)
    
    def print_node(node, indent=0, max_depth=3):
        if indent > max_depth:
            return
        
        node_text = node.text.decode('utf-8', errors='replace')
        preview = node_text[:50].replace('\n', '↵')
        
        print('  ' * indent + f"[{node.type}] \"{preview}\"")
        
        for child in node.children:
            print_node(child, indent + 1, max_depth)
    
    print(f"\n{'='*70}")
    print(f"File: {filepath}")
    print(f"{'='*70}\n")
    
    # Show first 3 levels of the tree
    print_node(tree.root_node, max_depth=3)
    
    # Statistics
    print(f"\n{'='*70}")
    print(f"Total nodes: {len(list(tree.root_node.children))}")
    print(f"{'='*70}\n")

# Explore specific files
explore_ast('juice-shop-master/routes/login.ts')