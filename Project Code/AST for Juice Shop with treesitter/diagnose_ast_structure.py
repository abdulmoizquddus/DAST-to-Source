import json
import os

def diagnose_routes(ast_file):
    """
    Diagnose why routes aren't being found
    """
    
    print(f"Loading ASTs from {ast_file}...")
    with open(ast_file, 'r', encoding='utf-8') as f:
        asts = json.load(f)
    
    print(f"Loaded {len(asts)} files\n")
    
    # Look for files that likely contain routes
    route_files = []
    
    for filepath in asts.keys():
        basename = os.path.basename(filepath).lower()
        
        # Check if filename suggests routes
        if any(keyword in basename for keyword in ['route', 'server', 'app', 'index']):
            route_files.append(filepath)
    
    print(f"Found {len(route_files)} potential route files:")
    for rf in route_files[:10]:
        print(f"  - {rf}")
    
    if not route_files:
        print("\n⚠️  No obvious route files found. Searching all files for 'app.' or 'router.'...")
        
        # Search all files for route-like patterns
        for filepath, data in asts.items():
            if isinstance(data, dict) and 'ast' in data:
                ast = data['ast']
            else:
                ast = data
            
            # Convert to string and search
            ast_str = str(ast)
            
            if 'router.' in ast_str.lower() or 'app.get' in ast_str.lower() or 'app.post' in ast_str.lower():
                route_files.append(filepath)
                print(f"  ✅ Found route patterns in: {filepath}")
    
    print(f"\n{'='*80}")
    print("ANALYZING FIRST ROUTE FILE IN DETAIL")
    print(f"{'='*80}\n")
    
    if route_files:
        # Analyze first route file
        first_file = route_files[0]
        print(f"Examining: {first_file}\n")
        
        data = asts[first_file]
        if isinstance(data, dict) and 'ast' in data:
            ast = data['ast']
        else:
            ast = data
        
        # Show AST structure
        print("AST Structure (first 3 levels):")
        print_ast_structure(ast, max_depth=3)
        
        # Search for call expressions
        print(f"\n{'='*80}")
        print("CALL EXPRESSIONS IN THIS FILE:")
        print(f"{'='*80}\n")
        
        call_expressions = find_call_expressions(ast)
        
        print(f"Found {len(call_expressions)} call expressions\n")
        
        for i, call_expr in enumerate(call_expressions[:20]):  # Show first 20
            print(f"Call {i+1}:")
            print(f"  Type: {call_expr['type']}")
            print(f"  Line: {call_expr['start']['row'] + 1}")
            print(f"  Text: {call_expr.get('text', '')[:100]}")
            
            # Show children
            print(f"  Children ({len(call_expr.get('children', []))}):")
            for child in call_expr.get('children', [])[:5]:
                print(f"    - {child['type']}: {child.get('text', '')[:50]}")
            print()
        
        # Save detailed structure
        output = {
            'file': first_file,
            'ast_root_type': ast['type'],
            'ast_children_count': len(ast.get('children', [])),
            'call_expressions': call_expressions[:50]
        }
        
        with open('../Filebase/ast_diagnosis.json', 'w') as f:
            json.dump(output, f, indent=2)
        
        print(f"✅ Detailed analysis saved to ../Filebase/ast_diagnosis.json")


def print_ast_structure(node, depth=0, max_depth=3):
    """Print AST structure"""
    if depth > max_depth:
        return
    
    indent = "  " * depth
    text_preview = node.get('text', '')[:40].replace('\n', '↵')
    
    print(f"{indent}[{node['type']}] {text_preview}")
    
    for child in node.get('children', [])[:10]:  # Limit children shown
        print_ast_structure(child, depth + 1, max_depth)


def find_call_expressions(node, calls=None):
    """Find all call expressions"""
    if calls is None:
        calls = []
    
    if node['type'] == 'call_expression':
        calls.append(node)
    
    for child in node.get('children', []):
        find_call_expressions(child, calls)
    
    return calls


if __name__ == "__main__":
    import sys
    
    ast_file = '../Filebase/juice_shop_asts.json'
    if len(sys.argv) > 1:
        ast_file = sys.argv[1]
    
    diagnose_routes(ast_file)