from tree_sitter_languages import get_parser

# Get the TypeScript parser
parser = get_parser('typescript')

# Read a Juice Shop file
with open('juice-shop-master/routes/login.ts', 'rb') as f:
    source_code = f.read()

# Parse it
tree = parser.parse(source_code)
root = tree.root_node

print(f"Root node type: {root.type}")
print(f"Number of children: {len(root.children)}")