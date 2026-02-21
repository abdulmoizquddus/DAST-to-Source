from tree_sitter_languages import get_parser

parser = get_parser('typescript')

with open('juice-shop-master/routes/login.ts', 'rb') as f:
    source_code = f.read()

tree = parser.parse(source_code)

def walk_tree(node, depth=0):
    indent = "  " * depth
    node_text = node.text.decode('utf-8', errors='replace')
    preview = node_text[:50].replace('\n', ' ')
    
    print(f"{indent}[{node.type}] {preview}")
    
    for child in node.children:
        walk_tree(child, depth + 1)

walk_tree(tree.root_node)