import os
import re

def search_source_for_routes(juice_shop_dir):
    """
    Search actual source files for route definitions
    """
    
    print(f"Searching source code in: {juice_shop_dir}\n")
    
    routes_found = []
    
    # Common route file patterns
    for root, dirs, files in os.walk(juice_shop_dir):
        # Skip node_modules
        if 'node_modules' in root:
            continue
        
        for file in files:
            if file.endswith('.ts') or file.endswith('.js'):
                filepath = os.path.join(root, file)
                
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    
                    # Search for route patterns
                    patterns = [
                        r'app\.(get|post|put|delete|patch)\s*\(\s*[\'"]([^\'"]+)[\'"]',
                        r'router\.(get|post|put|delete|patch)\s*\(\s*[\'"]([^\'"]+)[\'"]',
                    ]
                    
                    for pattern in patterns:
                        matches = re.findall(pattern, content)
                        
                        for match in matches:
                            method = match[0].upper()
                            path = match[1]
                            
                            routes_found.append({
                                'method': method,
                                'path': path,
                                'file': filepath
                            })
                
                except Exception as e:
                    pass
    
    print(f"{'='*80}")
    print(f"ROUTES FOUND IN SOURCE CODE")
    print(f"{'='*80}\n")
    
    # Print routes
    for route in sorted(routes_found, key=lambda r: r['path']):
        print(f"{route['method']:6} {route['path']}")
        print(f"       {route['file']}")
        print()
    
    print(f"\nTotal routes found: {len(routes_found)}")
    
    # Search specifically for Feedbacks
    print(f"\n{'='*80}")
    print("FEEDBACK ROUTES:")
    print(f"{'='*80}\n")
    
    feedback_routes = [r for r in routes_found if 'feedback' in r['path'].lower()]
    
    if feedback_routes:
        for route in feedback_routes:
            print(f"{route['method']} {route['path']}")
            print(f"  File: {route['file']}")
            print()
    else:
        print("❌ No Feedback routes found")


if __name__ == "__main__":
    import sys
    
    juice_shop_dir = 'juice-shop-master'
    if len(sys.argv) > 1:
        juice_shop_dir = sys.argv[1]
    
    if not os.path.exists(juice_shop_dir):
        print(f"❌ Directory not found: {juice_shop_dir}")
        print("\nUsage: python search_source_files.py <juice-shop-directory>")
        sys.exit(1)
    
    search_source_for_routes(juice_shop_dir)