import json
import os

def find_routes_in_ast(ast_json_file):
    """
    Debug script to find all route definitions in AST
    """
    print(f"Loading ASTs from {ast_json_file}...")
    
    with open(ast_json_file, 'r', encoding='utf-8') as f:
        asts = json.load(f)
    
    print(f"Found {len(asts)} files\n")
    
    routes_found = []
    
    for filepath, data in asts.items():
        # Skip if not a route-related file
        if 'route' not in filepath.lower() and 'server' not in filepath.lower():
            continue
        
        print(f"Checking: {filepath}")
        
        # Get AST
        if isinstance(data, dict) and 'ast' in data:
            ast = data['ast']
        else:
            ast = data
        
        # Search for route patterns
        routes = search_for_routes(ast, filepath)
        
        if routes:
            print(f"  ✅ Found {len(routes)} route(s):")
            for route in routes:
                print(f"     {route['method']} {route['path']} at line {route['line']}")
                routes_found.append(route)
        
        print()
    
    print(f"\n{'='*80}")
    print(f"Total routes found: {len(routes_found)}")
    print(f"{'='*80}\n")
    
    # Save to file
    with open('../Filebase/found_routes.json', 'w') as f:
        json.dump(routes_found, f, indent=2)
    
    print("✅ Routes saved to ../Filebase/found_routes.json")
    
    return routes_found


def search_for_routes(node, filepath, routes=None):
    """Recursively search for route definitions"""
    if routes is None:
        routes = []
    
    # Get node text
    text = node.get('text', '')[:500]
    
    # Check for common route patterns
    if node['type'] == 'call_expression':
        # Express.js style: app.get('/path', ...)
        if '.get(' in text or '.post(' in text or '.put(' in text or '.delete(' in text or '.patch(' in text:
            route_info = extract_route_info(node, filepath)
            if route_info:
                routes.append(route_info)
    
    # Recurse
    for child in node.get('children', []):
        search_for_routes(child, filepath, routes)
    
    return routes


def extract_route_info(node, filepath):
    """Extract route information from a call expression node"""
    text = node.get('text', '')[:500]
    
    # Determine method
    method = None
    for m in ['get', 'post', 'put', 'delete', 'patch']:
        if f'.{m}(' in text:
            method = m.upper()
            break
    
    if not method:
        return None
    
    # Extract path from arguments
    path = None
    handler = None
    
    for child in node.get('children', []):
        if child['type'] == 'arguments':
            args = child.get('children', [])
            
            for arg in args:
                # First string is usually the path
                if arg['type'] == 'string' and not path:
                    path = arg.get('text', '').strip('"\'')
                
                # Handler could be identifier or arrow function
                elif arg['type'] in ['identifier', 'arrow_function', 'function_expression']:
                    handler = arg.get('text', '')[:50]
    
    if path:
        return {
            'method': method,
            'path': path,
            'handler': handler,
            'file': filepath,
            'line': node['start']['row'] + 1,
            'full_text': text
        }
    
    return None


if __name__ == "__main__":
    import sys
    
    ast_file = '../Filebase/juice_shop_asts.json'
    if len(sys.argv) > 1:
        ast_file = sys.argv[1]
    
    routes = find_routes_in_ast(ast_file)
    
    # Search for Feedback routes specifically
    print("\nSearching specifically for Feedback routes:")
    feedback_routes = [r for r in routes if 'feedback' in r['path'].lower()]
    
    if feedback_routes:
        print(f"✅ Found {len(feedback_routes)} Feedback route(s):")
        for route in feedback_routes:
            print(f"   {route['method']} {route['path']}")
            print(f"   File: {os.path.basename(route['file'])}:{route['line']}")
            print(f"   Handler: {route['handler'][:100]}")
            print()
    else:
        print("❌ No Feedback routes found")