from tree_sitter_languages import get_parser
import os
import json

typescript_parser = get_parser('typescript')
javascript_parser = get_parser('javascript')

def node_to_dict(node):
    """Convert a tree-sitter node to a dictionary"""
    return {
        'type': node.type,
        'start': {'row': node.start_point[0], 'col': node.start_point[1]},
        'end': {'row': node.end_point[0], 'col': node.end_point[1]},
        'text': node.text.decode('utf-8', errors='replace')[:100],  # First 100 chars
        'children': [node_to_dict(child) for child in node.children]
    }

def parse_directory(directory):
    asts = {}
    
    for root, dirs, files in os.walk(directory):
        if 'node_modules' in root:
            continue
            
        for file in files:
            filepath = os.path.join(root, file)
            
            if file.endswith('.ts') or file.endswith('.tsx'):
                parser = typescript_parser
            elif file.endswith('.js') or file.endswith('.jsx'):
                parser = javascript_parser
            else:
                continue
            
            try:
                with open(filepath, 'rb') as f:
                    code = f.read()
                
                tree = parser.parse(code)
                asts[filepath] = node_to_dict(tree.root_node)
                print(f"✅ Converted: {filepath}")
            except Exception as e:
                print(f"⚠️  Skipped: {filepath}")
    
    return asts

# Parse and save
print("Parsing files...")
all_asts = parse_directory('juice-shop-master')

print("\nSaving to JSON...")
with open('juice_shop_asts.json', 'w', encoding='utf-8') as f:
    json.dump(all_asts, f, indent=2)

print(f"✅ Saved {len(all_asts)} ASTs to juice_shop_asts.json")