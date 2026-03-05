import json
import os

class CompleteExecutionExtractor:
    """
    Extract execution paths for routes
    """
    
    def __init__(self, ast_json_file, call_graph_file):
        """Load data"""
        
        print("Loading data...")
        
        # Load ASTs
        with open(ast_json_file, 'r', encoding='utf-8') as f:
            self.asts = json.load(f)
        
        # Load call graph
        with open(call_graph_file, 'r', encoding='utf-8') as f:
            self.call_graph = json.load(f)
        
        self.routes = self.call_graph['routes']
        self.functions = self.call_graph['functions']
        self.calls = self.call_graph['calls']
        
        print(f"✅ Loaded {len(self.asts)} ASTs")
        print(f"✅ Loaded {len(self.routes)} routes")
        print(f"✅ Loaded {len(self.functions)} functions\n")
    
    def find_routes(self, pattern=None):
        """Find routes matching pattern (or all if None)"""
        if pattern is None:
            return self.routes
        
        matches = []
        for route in self.routes:
            route_str = f"{route['method']} {route['path']}"
            if pattern in route_str or pattern in route['path']:
                matches.append(route)
        return matches
    
    def get_route_key(self, route):
        """Get route key for lookup"""
        return f"[{route['method']} {route['path']}]"
    
    def trace_execution_path(self, route):
        """Trace execution path for a route"""
        
        route_key = self.get_route_key(route)
        
        execution_info = {
            'route': f"{route['method']} {route['path']}",
            'file': route['file'],
            'line': route['line'],
            'handler_type': route.get('handler_type', 'unknown'),
            'handler_preview': route.get('handler_preview', 'unknown'),
            'direct_calls': [],
            'all_nested_calls': [],
            'execution_chain': []
        }
        
        # Get direct calls from this route
        if route_key in self.functions:
            func_info = self.functions[route_key]
            execution_info['direct_calls'] = func_info.get('calls', [])
            
            # Get nested calls
            execution_info['all_nested_calls'] = self.get_all_nested_calls(route_key)
            
            # Build execution chain
            execution_info['execution_chain'] = self.build_execution_chain(route_key)
        
        return execution_info
    
    def get_all_nested_calls(self, func_name, max_depth=10):
        """Get all nested function calls"""
        all_calls = []
        visited = set()
        
        def collect(name, depth=0):
            if depth > max_depth or name in visited:
                return
            
            visited.add(name)
            
            if name in self.functions:
                calls = self.functions[name].get('calls', [])
                for call in calls:
                    if call not in all_calls:
                        all_calls.append(call)
                    collect(call, depth + 1)
        
        collect(func_name)
        return all_calls
    
    def build_execution_chain(self, func_name, max_depth=10):
        """Build execution chain with hierarchy"""
        chain = []
        visited = set()
        
        def build(name, depth=0, path=[]):
            if depth > max_depth or name in visited:
                return
            
            visited.add(name)
            current_path = path + [name]
            
            if name in self.functions:
                calls = self.functions[name].get('calls', [])
                
                if calls:
                    for call in calls:
                        chain.append({
                            'function': call,
                            'depth': depth + 1,
                            'path': current_path + [call],
                            'location': self.get_function_location(call)
                        })
                        build(call, depth + 1, current_path)
                else:
                    # Leaf node
                    if depth > 0:  # Don't add root
                        chain.append({
                            'function': name,
                            'depth': depth,
                            'path': current_path,
                            'location': self.get_function_location(name),
                            'is_leaf': True
                        })
        
        build(func_name)
        return chain
    
    def get_function_location(self, func_name):
        """Get function location"""
        if func_name in self.functions:
            return {
                'file': self.functions[func_name]['file'],
                'line': self.functions[func_name]['line']
            }
        return {'file': 'unknown', 'line': 0}
    
    def analyze_single_route(self, pattern):
        """Analyze a single route and print detailed info"""
        
        print(f"\n{'='*80}")
        print(f"EXECUTION PATH ANALYSIS: {pattern}")
        print(f"{'='*80}\n")
        
        routes = self.find_routes(pattern)
        
        if not routes:
            print(f"❌ No routes found matching: {pattern}\n")
            return None
        
        print(f"Found {len(routes)} matching route(s)\n")
        
        results = []
        
        for route in routes:
            print(f"{'-'*80}")
            print(f"Route: {route['method']} {route['path']}")
            print(f"File: {os.path.basename(route['file'])}:{route['line']}")
            print(f"Handler: {route.get('handler_preview', 'unknown')[:80]}")
            print(f"{'-'*80}\n")
            
            exec_info = self.trace_execution_path(route)
            
            # Direct calls
            if exec_info['direct_calls']:
                print(f"Direct function calls ({len(exec_info['direct_calls'])}):")
                for call in exec_info['direct_calls']:
                    loc = self.get_function_location(call)
                    print(f"  → {call}")
                    print(f"     {os.path.basename(loc['file'])}:{loc['line']}")
                print()
            else:
                print("No direct function calls found\n")
            
            # Execution chain
            if exec_info['execution_chain']:
                print(f"Complete execution chain ({len(exec_info['execution_chain'])} calls):")
                
                # Group by depth for better visualization
                by_depth = {}
                for item in exec_info['execution_chain']:
                    depth = item['depth']
                    if depth not in by_depth:
                        by_depth[depth] = []
                    by_depth[depth].append(item)
                
                for depth in sorted(by_depth.keys()):
                    items = by_depth[depth]
                    indent = "  " * depth
                    
                    for item in items[:10]:  # Limit per depth
                        func = item['function']
                        loc = item['location']
                        
                        print(f"{indent}→ {func}")
                        print(f"{indent}  ({os.path.basename(loc['file'])}:{loc['line']})")
                
                if len(exec_info['execution_chain']) > 50:
                    print(f"\n  ... and {len(exec_info['execution_chain']) - 50} more")
                
                print()
            
            # Database calls
            db_calls = self.find_database_calls(exec_info['all_nested_calls'])
            if db_calls:
                print(f"🗄️  Database operations ({len(db_calls)}):")
                for db_call in db_calls:
                    print(f"  → {db_call}")
                print()
            
            # Validation calls
            val_calls = self.find_validation_calls(exec_info['all_nested_calls'])
            if val_calls:
                print(f"🛡️  Validation/Security ({len(val_calls)}):")
                for val_call in val_calls:
                    print(f"  → {val_call}")
                print()
            
            results.append(exec_info)
            print()
        
        return results
    
    def find_database_calls(self, function_list):
        """Find database-related functions"""
        db_patterns = ['query', 'execute', 'findAll', 'findOne', 'create', 
                       'update', 'delete', 'insert', 'save', 'Model.']
        
        db_calls = []
        for func in function_list:
            if any(pattern in func.lower() for pattern in db_patterns):
                db_calls.append(func)
        
        return db_calls
    
    def find_validation_calls(self, function_list):
        """Find validation/security functions"""
        val_patterns = ['validate', 'sanitize', 'verify', 'check', 
                        'authenticate', 'authorize', 'security.']
        
        val_calls = []
        for func in function_list:
            if any(pattern in func.lower() for pattern in val_patterns):
                val_calls.append(func)
        
        return val_calls
    
    def analyze_all_routes(self, output_file='../Filebase/all_routes_execution_paths.json'):
        """Analyze ALL routes and save to file"""
        
        print(f"\n{'='*80}")
        print("ANALYZING ALL ROUTES")
        print(f"{'='*80}\n")
        
        print(f"Processing {len(self.routes)} routes...")
        
        all_results = []
        
        for i, route in enumerate(self.routes, 1):
            if i % 50 == 0:
                print(f"  Processed {i}/{len(self.routes)}...")
            
            exec_info = self.trace_execution_path(route)
            
            # Add analysis
            exec_info['has_database_calls'] = len(self.find_database_calls(exec_info['all_nested_calls'])) > 0
            exec_info['has_validation'] = len(self.find_validation_calls(exec_info['all_nested_calls'])) > 0
            exec_info['total_calls'] = len(exec_info['all_nested_calls'])
            
            all_results.append(exec_info)
        
        # Save to JSON
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(all_results, f, indent=2)
        
        print(f"\n✅ Saved execution paths for {len(all_results)} routes to: {output_file}")
        
        # Print summary statistics
        self.print_summary_statistics(all_results)
        
        return all_results
    
    def print_summary_statistics(self, results):
        """Print summary statistics"""
        
        print(f"\n{'='*80}")
        print("SUMMARY STATISTICS")
        print(f"{'='*80}\n")
        
        total = len(results)
        with_db = sum(1 for r in results if r['has_database_calls'])
        with_val = sum(1 for r in results if r['has_validation'])
        no_calls = sum(1 for r in results if r['total_calls'] == 0)
        
        print(f"Total routes: {total}")
        print(f"Routes with database calls: {with_db} ({with_db/total*100:.1f}%)")
        print(f"Routes with validation: {with_val} ({with_val/total*100:.1f}%)")
        print(f"Routes with NO calls: {no_calls} ({no_calls/total*100:.1f}%)")
        print()
        
        # Most complex routes
        by_complexity = sorted(results, key=lambda r: r['total_calls'], reverse=True)
        
        print("Most complex routes (by function calls):")
        for i, route in enumerate(by_complexity[:10], 1):
            print(f"  {i}. {route['route']} - {route['total_calls']} calls")
        print()
        
        # Routes without validation but with database
        risky = [r for r in results if r['has_database_calls'] and not r['has_validation']]
        if risky:
            print(f"⚠️  Potentially risky routes ({len(risky)}):")
            print("   (Database access without validation)")
            for route in risky[:10]:
                print(f"  → {route['route']}")
            if len(risky) > 10:
                print(f"  ... and {len(risky) - 10} more")
        
        print(f"\n{'='*80}\n")
    
    def export_to_csv(self, results, output_file='../Filebase/routes_analysis.csv'):
        """Export results to CSV"""
        
        import csv
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            
            # Header
            writer.writerow([
                'Method', 'Path', 'File', 'Line', 
                'Direct Calls', 'Total Calls', 
                'Has Database', 'Has Validation'
            ])
            
            # Data
            for result in results:
                writer.writerow([
                    result['route'].split()[0],  # Method
                    result['route'].split(maxsplit=1)[1] if ' ' in result['route'] else result['route'],  # Path
                    os.path.basename(result['file']),
                    result['line'],
                    len(result['direct_calls']),
                    result['total_calls'],
                    'Yes' if result['has_database_calls'] else 'No',
                    'Yes' if result['has_validation'] else 'No'
                ])
        
        print(f"✅ Exported to CSV: {output_file}")


def main():
    import sys
    
    ast_file = '../Filebase/juice_shop_asts.json'
    call_graph_file = '../Filebase/working_call_graph.json'
    
    extractor = CompleteExecutionExtractor(ast_file, call_graph_file)
    
    if len(sys.argv) > 1:
        # Analyze specific route
        pattern = sys.argv[1]
        
        if pattern == '--all':
            # Analyze all routes
            results = extractor.analyze_all_routes()
            extractor.export_to_csv(results)
        else:
            # Analyze single route
            extractor.analyze_single_route(pattern)
    
    else:
        print("Usage:")
        print("  python complete_execution_extractor.py <endpoint>     # Analyze specific route")
        print("  python complete_execution_extractor.py --all          # Analyze ALL routes")
        print()
        print("Examples:")
        print("  python complete_execution_extractor.py '/api/Feedbacks'")
        print("  python complete_execution_extractor.py --all")


if __name__ == "__main__":
    main()