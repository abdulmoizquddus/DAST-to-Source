from tree_sitter_languages import get_parser
import os
import json

php_parser = get_parser('php')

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
        # Skip vendor and node_modules
        if 'vendor' in root or 'node_modules' in root:
            continue
            
        for file in files:
            # Only process .php files
            if not file.endswith('.php'):
                continue
            
            filepath = os.path.join(root, file)
            
            try:
                with open(filepath, 'rb') as f:
                    code = f.read()
                
                tree = php_parser.parse(code)
                asts[filepath] = node_to_dict(tree.root_node)
                print(f"✅ Converted: {filepath}")
            except Exception as e:
                print(f"⚠️  Skipped: {filepath} - {str(e)[:50]}")
    
    return asts

# Parse and save
print("Parsing DVWA files...")
all_asts = parse_directory('DVWA-master/DVWA-master')

print("\nSaving to JSON...")
with open('dvwa_asts.json', 'w', encoding='utf-8') as f:
    json.dump(all_asts, f, indent=2)

print(f"✅ Saved {len(all_asts)} ASTs to dvwa_asts.json")