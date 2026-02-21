from tree_sitter_languages import get_parser
import os

typescript_parser = get_parser('typescript')
javascript_parser = get_parser('javascript')

def parse_directory(directory):
    trees = {}
    skipped = []
    
    for root, dirs, files in os.walk(directory):
        if 'node_modules' in root:
            continue
            
        for file in files:
            filepath = os.path.join(root, file)
            
            # Choose parser based on file extension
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
                trees[filepath] = tree
                print(f"✅ Parsed: {filepath}")
            except Exception as e:
                skipped.append((filepath, str(e)))
                print(f"⚠️  Skipped: {filepath} - {str(e)[:50]}")
    
    return trees, skipped

all_trees, skipped = parse_directory('juice-shop-master')

print(f"\n{'='*60}")
print(f"📊 Total files parsed: {len(all_trees)}")
print(f"⚠️  Files skipped: {len(skipped)}")
print(f"{'='*60}\n")

if skipped:
    print("Skipped files:")
    for filepath, error in skipped[:10]:  # Show first 10
        print(f"  - {filepath}")