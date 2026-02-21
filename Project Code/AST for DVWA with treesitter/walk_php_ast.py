from tree_sitter_languages import get_parser

php_parser = get_parser('php')

with open('DVWA-master/DVWA-master/vulnerabilities/sqli/source/low.php', 'rb') as f:
    code = f.read()

tree = php_parser.parse(code)

def walk_tree(node, depth=0):
    indent = "  " * depth
    node_text = node.text.decode('utf-8', errors='replace')
    preview = node_text[:50].replace('\n', ' ')
    
    print(f"{indent}[{node.type}] {preview}")
    
    for child in node.children:
        walk_tree(child, depth + 1)

walk_tree(tree.root_node)