from tree_sitter_languages import get_parser
import os

php_parser = get_parser('php')

def parse_directory(directory):
    trees = {}
    skipped = []
    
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
                trees[filepath] = tree
                print(f"✅ Parsed: {filepath}")
            except Exception as e:
                skipped.append((filepath, str(e)))
                print(f"⚠️  Skipped: {filepath} - {str(e)[:50]}")
    
    return trees, skipped

# Parse DVWA
all_trees, skipped = parse_directory('DVWA-master/DVWA-master')

print(f"\n{'='*60}")
print(f"📊 Total PHP files parsed: {len(all_trees)}")
print(f"⚠️  Files skipped: {len(skipped)}")
print(f"{'='*60}\n")