import json
import os

class RouteFunctionFinder:
    """
    Find all functions called by a specific route
    """
    
    def __init__(self, call_graph_file):
        """Load the call graph"""
        print(f"Loading call graph from {call_graph_file}...")
        
        with open(call_graph_file, 'r', encoding='utf-8') as f:
            self.call_graph = json.load(f)
        
        self.functions = self.call_graph['functions']
        self.calls = self.call_graph['calls']
        
        print(f"✅ Loaded {len(self.functions)} functions and {len(self.calls)} calls\n")
    
    def find_route_handler(self, route_pattern):
        """
        Find the handler function for a route
        
        Args:
            route_pattern: Route to search for (e.g., '/api/Feedbacks')
        
        Returns:
            Handler function name or None
        """
        # Search for route in function names
        matches = []
        
        for func_name, func_info in self.functions.items():
            # Check if function name contains the route
            if route_pattern in func_name:
                matches.append({
                    'function': func_name,
                    'file': func_info['file'],
                    'line': func_info['line'],
                    'type': func_info['type']
                })
        
        return matches
    
    def get_all_called_functions(self, function_name, max_depth=10):
        """
        Get all functions called by a function (recursively)
        
        Args:
            function_name: Starting function
            max_depth: Maximum recursion depth
        
        Returns:
            Dictionary with function call tree
        """
        visited = set()
        call_tree = {}
        
        def traverse(func, depth=0):
            if depth > max_depth or func in visited:
                return []
            
            visited.add(func)
            
            # Get direct callees
            if func in self.functions:
                callees = self.functions[func].get('calls', [])
            else:
                # Function not in our graph, get from call relationships
                callees = [c['callee'] for c in self.calls if c['caller'] == func]
            
            result = []
            for callee in callees:
                # Get location info
                location = self.get_function_location(callee)
                
                result.append({
                    'name': callee,
                    'depth': depth + 1,
                    'location': location,
                    'calls': traverse(callee, depth + 1)
                })
            
            return result
        
        call_tree = {
            'function': function_name,
            'location': self.get_function_location(function_name),
            'calls': traverse(function_name)
        }
        
        return call_tree
    
    def get_function_location(self, func_name):
        """Get file and line number for a function"""
        if func_name in self.functions:
            return {
                'file': self.functions[func_name]['file'],
                'line': self.functions[func_name]['line']
            }
        return {'file': 'unknown', 'line': 0}
    
    def get_all_functions_flat(self, function_name, max_depth=10):
        """
        Get a flat list of all functions called (direct and indirect)
        
        Returns:
            List of unique function names
        """
        all_functions = set()
        
        def collect(func, depth=0):
            if depth > max_depth or func in all_functions:
                return
            
            all_functions.add(func)
            
            # Get callees
            if func in self.functions:
                callees = self.functions[func].get('calls', [])
            else:
                callees = [c['callee'] for c in self.calls if c['caller'] == func]
            
            for callee in callees:
                collect(callee, depth + 1)
        
        collect(function_name)
        all_functions.discard(function_name)  # Remove the starting function
        
        return list(all_functions)
    
    def print_call_tree(self, call_tree, indent=0):
        """Pretty print the call tree"""
        func_name = call_tree['function']
        location = call_tree['location']
        
        filename = os.path.basename(location['file'])
        print(f"{'  ' * indent}📍 {func_name}")
        print(f"{'  ' * indent}   └─ {filename}:{location['line']}")
        
        for call in call_tree.get('calls', []):
            self.print_call_tree(call, indent + 1)
    
    def print_flat_list(self, function_name, functions):
        """Print a flat list of all called functions"""
        print(f"\n{'='*80}")
        print(f"All functions called by: {function_name}")
        print(f"{'='*80}\n")
        
        # Group by file
        by_file = {}
        for func in functions:
            location = self.get_function_location(func)
            file = location['file']
            
            if file not in by_file:
                by_file[file] = []
            
            by_file[file].append({
                'name': func,
                'line': location['line']
            })
        
        # Print grouped by file
        for file in sorted(by_file.keys()):
            filename = os.path.basename(file)
            print(f"📁 {filename}")
            
            for func_info in sorted(by_file[file], key=lambda x: x['line']):
                print(f"   • {func_info['name']}() - line {func_info['line']}")
            print()
    
    def find_database_calls(self, function_name):
        """Find all database-related calls in the call chain"""
        all_funcs = self.get_all_functions_flat(function_name)
        
        db_patterns = [
            'query', 'execute', 'findAll', 'findOne', 'create', 
            'update', 'delete', 'insert', 'select',
            'save', 'remove', 'find'
        ]
        
        db_calls = []
        for func in all_funcs:
            if any(pattern in func.lower() for pattern in db_patterns):
                location = self.get_function_location(func)
                db_calls.append({
                    'function': func,
                    'file': location['file'],
                    'line': location['line']
                })
        
        return db_calls
    
    def find_validation_calls(self, function_name):
        """Find all validation/security calls in the call chain"""
        all_funcs = self.get_all_functions_flat(function_name)
        
        validation_patterns = [
            'validate', 'sanitize', 'verify', 'check', 
            'authenticate', 'authorize', 'filter', 'escape'
        ]
        
        validation_calls = []
        for func in all_funcs:
            if any(pattern in func.lower() for pattern in validation_patterns):
                location = self.get_function_location(func)
                validation_calls.append({
                    'function': func,
                    'file': location['file'],
                    'line': location['line']
                })
        
        return validation_calls
    
    def analyze_route(self, route_pattern):
        """Complete analysis of a route"""
        print(f"\n{'='*80}")
        print(f"ROUTE ANALYSIS: {route_pattern}")
        print(f"{'='*80}\n")
        
        # Step 1: Find route handler
        print("Step 1: Finding route handler...")
        handlers = self.find_route_handler(route_pattern)
        
        if not handlers:
            print(f"❌ No handler found for route: {route_pattern}\n")
            print("Searching for similar routes...")
            
            # Try to find similar routes
            for func_name in self.functions.keys():
                if 'api' in func_name.lower() and 'feedback' in func_name.lower():
                    print(f"  Found: {func_name}")
            
            return
        
        print(f"✅ Found {len(handlers)} handler(s):\n")
        for handler in handlers:
            print(f"   {handler['function']}")
            print(f"   └─ {os.path.basename(handler['file'])}:{handler['line']}\n")
        
        # Analyze each handler
        for handler in handlers:
            func_name = handler['function']
            
            print(f"\n{'-'*80}")
            print(f"Analyzing: {func_name}")
            print(f"{'-'*80}\n")
            
            # Step 2: Get call tree
            print("Step 2: Building call tree...")
            call_tree = self.get_all_called_functions(func_name)
            self.print_call_tree(call_tree)
            
            # Step 3: Get flat list
            all_funcs = self.get_all_functions_flat(func_name)
            print(f"\n✅ Total functions called: {len(all_funcs)}")
            
            # Step 4: Find database calls
            print("\nStep 3: Finding database calls...")
            db_calls = self.find_database_calls(func_name)
            
            if db_calls:
                print(f"✅ Found {len(db_calls)} database call(s):")
                for db_call in db_calls:
                    print(f"   🗄️  {db_call['function']}")
                    print(f"      {os.path.basename(db_call['file'])}:{db_call['line']}")
            else:
                print("   No database calls found")
            
            # Step 5: Find validation calls
            print("\nStep 4: Finding validation/security calls...")
            val_calls = self.find_validation_calls(func_name)
            
            if val_calls:
                print(f"✅ Found {len(val_calls)} validation call(s):")
                for val_call in val_calls:
                    print(f"   🛡️  {val_call['function']}")
                    print(f"      {os.path.basename(val_call['file'])}:{val_call['line']}")
            else:
                print("   ⚠️  No validation calls found")
            
            # Print flat list
            self.print_flat_list(func_name, all_funcs)
    
    def export_route_analysis(self, route_pattern, output_file):
        """Export route analysis to JSON"""
        handlers = self.find_route_handler(route_pattern)
        
        if not handlers:
            print(f"❌ No handler found for: {route_pattern}")
            return
        
        results = []
        
        for handler in handlers:
            func_name = handler['function']
            
            result = {
                'route': route_pattern,
                'handler': func_name,
                'handler_location': handler,
                'call_tree': self.get_all_called_functions(func_name),
                'all_functions': self.get_all_functions_flat(func_name),
                'database_calls': self.find_database_calls(func_name),
                'validation_calls': self.find_validation_calls(func_name)
            }
            
            results.append(result)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2)
        
        print(f"✅ Analysis exported to {output_file}")


def main():
    import sys
    
    # Load call graph
    call_graph_file = '../Filebase/improved_call_graph.json'
    
    if len(sys.argv) < 2:
        print("Usage: python route_function_finder.py <route_pattern> [call_graph.json]")
        print("\nExample:")
        print("  python route_function_finder.py '/api/Feedbacks'")
        print("  python route_function_finder.py '/api/Users/search'")
        return
    
    route_pattern = sys.argv[1]
    
    if len(sys.argv) > 2:
        call_graph_file = sys.argv[2]
    
    # Create finder
    finder = RouteFunctionFinder(call_graph_file)
    
    # Analyze route
    finder.analyze_route(route_pattern)
    
    # Export results
    output_file = f"../Filebase/route_analysis_{route_pattern.replace('/', '_')}.json"
    finder.export_route_analysis(route_pattern, output_file)


if __name__ == "__main__":
    main()