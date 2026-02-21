from tree_sitter_languages import get_parser

# Get PHP parser
php_parser = get_parser('php')

# Parse a single PHP file
with open('DVWA-master/DVWA-master/vulnerabilities/sqli/source/low.php', 'rb') as f:
    code = f.read()

tree = php_parser.parse(code)
root = tree.root_node

print(f"Root node type: {root.type}")
print(f"Number of children: {len(root.children)}")