import psycopg2
import json
import os
from tabulate import tabulate
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class ImprovedASTQuery:
    """
    Query AST database with exact line numbers
    Uses environment variables for credentials
    """
    
    def __init__(self):
        """Connect using environment variables"""
        
        # Load from .env file
        host = os.getenv('DB_HOST', 'localhost')
        port = os.getenv('DB_PORT', '5432')
        user = os.getenv('DB_USER', 'postgres')
        password = os.getenv('DB_PASSWORD')
        database = os.getenv('DB_NAME', 'ast_database')
        
        if not password:
            print("❌ DB_PASSWORD not found in .env file")
            print("Create a .env file with:")
            print("DB_PASSWORD=your_password_here")
            raise Exception("Missing database password")
        
        self.conn = psycopg2.connect(
            host=host, port=port, user=user,
            password=password, database=database
        )
        self.cursor = self.conn.cursor()
        
        print(f"✅ Connected to {database} at {host}\n")
    
    def search_with_line_numbers(self, pattern, project=None, limit=50):
        """
        Search AST and show EXACT line numbers where pattern appears
        """
        
        print(f"\nSEARCHING FOR: '{pattern}'")
        print("="*80)
        
        query = """
            SELECT 
                p.project_name,
                f.filepath,
                f.language,
                f.ast_json
            FROM files f
            JOIN projects p ON f.project_id = p.project_id
            WHERE f.ast_json::text ILIKE %s
        """
        
        params = [f'%{pattern}%']
        
        if project:
            query += " AND p.project_name = %s"
            params.append(project)
        
        query += f" ORDER BY p.project_name, f.filepath LIMIT {limit}"
        
        self.cursor.execute(query, params)
        results = self.cursor.fetchall()
        
        if not results:
            print(f"❌ Pattern '{pattern}' not found")
            return
        
        print(f"Found in {len(results)} file(s)\n")
        
        all_matches = []
        
        for project_name, filepath, language, ast_json in results:
            # Find exact line numbers in AST
            line_numbers = self.find_pattern_in_ast(ast_json, pattern)
            
            for line_num, node_type, text_preview in line_numbers:
                all_matches.append([
                    project_name,
                    os.path.basename(filepath),
                    line_num,
                    node_type,
                    text_preview[:60]
                ])
        
        if all_matches:
            headers = ['Project', 'File', 'Line', 'Node Type', 'Code Preview']
            print(tabulate(all_matches, headers=headers, tablefmt='grid'))
            print(f"\nTotal matches: {len(all_matches)}")
        else:
            print("Pattern found in files but not in indexed nodes")
    
    def find_pattern_in_ast(self, ast_json, pattern):
        """
        Recursively search AST and return line numbers where pattern appears
        
        Returns:
            List of tuples: (line_number, node_type, text_preview)
        """
        
        matches = []
        pattern_lower = pattern.lower()
        
        def traverse(node):
            if isinstance(node, dict):
                node_type = node.get('type', '')
                node_text = node.get('text', '')
                
                # Check if pattern is in this node's text
                if pattern_lower in node_text.lower():
                    line_num = node.get('start', {}).get('row', 0) + 1
                    
                    matches.append((
                        line_num,
                        node_type,
                        node_text.replace('\n', ' ')[:80]
                    ))
                
                # Recurse to children
                for child in node.get('children', []):
                    traverse(child)
        
        traverse(ast_json)
        
        # Remove duplicates and sort by line number
        unique_matches = list(set(matches))
        unique_matches.sort(key=lambda x: x[0])
        
        return unique_matches
    
    def search_routes(self, path_pattern, project=None):
        """
        Search for routes with specific path pattern
        Shows exact line numbers
        """
        
        print(f"\nSEARCHING ROUTES FOR: '{path_pattern}'")
        print("="*80)
        
        query = """
            SELECT
                p.project_name,
                f.filepath,
                f.ast_json
            FROM files f
            JOIN projects p ON f.project_id = p.project_id
            WHERE (
                f.ast_json::text ILIKE %s
                OR f.ast_json::text ILIKE '%%app.get%%'
                OR f.ast_json::text ILIKE '%%app.post%%'
                OR f.ast_json::text ILIKE '%%router.get%%'
                OR f.ast_json::text ILIKE '%%router.post%%'
            )
        """
        
        params = [f'%{path_pattern}%']
        
        if project:
            query += " AND p.project_name = %s"
            params.append(project)
        
        self.cursor.execute(query, params)
        results = self.cursor.fetchall()
        
        all_routes = []
        
        for project_name, filepath, ast_json in results:
            routes = self.extract_routes_with_lines(ast_json, path_pattern)
            
            for route in routes:
                all_routes.append([
                    project_name,
                    os.path.basename(filepath),
                    route['method'],
                    route['path'],
                    route['line'],
                    route['handler'][:40]
                ])
        
        if all_routes:
            headers = ['Project', 'File', 'Method', 'Path', 'Line', 'Handler']
            print(tabulate(all_routes, headers=headers, tablefmt='grid'))
            print(f"\nFound {len(all_routes)} route(s)")
        else:
            print(f"❌ No routes found matching '{path_pattern}'")
    
    def extract_routes_with_lines(self, ast_json, path_filter=None):
        """
        Extract route definitions with line numbers
        """
        
        routes = []
        
        def traverse(node):
            if isinstance(node, dict):
                node_type = node.get('type', '')
                
                if node_type == 'call_expression':
                    text = node.get('text', '')
                    
                    # Check for route methods
                    for method in ['get', 'post', 'put', 'delete', 'patch']:
                        if f'.{method}(' in text.lower():
                            # Extract path and handler
                            path = None
                            handler = None
                            
                            for child in node.get('children', []):
                                if child.get('type') == 'arguments':
                                    args = child.get('children', [])
                                    
                                    for arg in args:
                                        if arg.get('type') == 'string' and not path:
                                            path = arg.get('text', '').strip('"\'')
                                        elif arg.get('type') in ['identifier', 'arrow_function', 'call_expression']:
                                            handler = arg.get('text', '')[:50]
                            
                            if path:
                                # Apply filter
                                if path_filter is None or path_filter.lower() in path.lower():
                                    routes.append({
                                        'method': method.upper(),
                                        'path': path,
                                        'line': node.get('start', {}).get('row', 0) + 1,
                                        'handler': handler or 'inline'
                                    })
                
                # Recurse
                for child in node.get('children', []):
                    traverse(child)
        
        traverse(ast_json)
        return routes
    
    def search_functions(self, function_pattern, project=None):
        """
        Search for function definitions with exact line numbers
        """
        
        print(f"\nSEARCHING FUNCTIONS FOR: '{function_pattern}'")
        print("="*80)
        
        query = """
            SELECT 
                p.project_name,
                f.filepath,
                f.ast_json
            FROM files f
            JOIN projects p ON f.project_id = p.project_id
            WHERE f.ast_json::text ILIKE %s
        """
        
        params = [f'%{function_pattern}%']
        
        if project:
            query += " AND p.project_name = %s"
            params.append(project)
        
        query += " LIMIT 50"
        
        self.cursor.execute(query, params)
        results = self.cursor.fetchall()
        
        all_functions = []
        
        for project_name, filepath, ast_json in results:
            functions = self.extract_functions_with_details(ast_json, function_pattern)
            
            for func in functions:
                all_functions.append([
                    project_name,
                    os.path.basename(filepath),
                    func['name'],
                    func['type'],
                    func['line'],
                    ', '.join(func['params']) if func['params'] else 'none'
                ])
        
        if all_functions:
            headers = ['Project', 'File', 'Function', 'Type', 'Line', 'Parameters']
            print(tabulate(all_functions, headers=headers, tablefmt='grid'))
            print(f"\nFound {len(all_functions)} function(s)")
        else:
            print(f"❌ No functions found matching '{function_pattern}'")
    
    def extract_functions_with_details(self, ast_json, name_filter=None):
        """
        Extract function definitions with all details
        """
        
        functions = []
        
        def traverse(node):
            if isinstance(node, dict):
                node_type = node.get('type', '')
                
                # Check if this is a function
                function_types = [
                    'function_declaration', 'function_definition',
                    'method_definition', 'arrow_function',
                    'function_expression'
                ]
                
                if node_type in function_types:
                    func_name = 'anonymous'
                    params = []
                    
                    # Extract function name
                    for child in node.get('children', []):
                        if child.get('type') in ['identifier', 'property_identifier']:
                            func_name = child.get('text', 'anonymous')
                        
                        # Extract parameters
                        elif child.get('type') in ['formal_parameters', 'parameters']:
                            for param in child.get('children', []):
                                if param.get('type') in ['identifier', 'required_parameter']:
                                    params.append(param.get('text', ''))
                    
                    # Apply filter
                    if name_filter is None or name_filter.lower() in func_name.lower():
                        functions.append({
                            'name': func_name,
                            'type': node_type,
                            'line': node.get('start', {}).get('row', 0) + 1,
                            'params': params
                        })
                
                # Recurse
                for child in node.get('children', []):
                    traverse(child)
        
        traverse(ast_json)
        return functions
    
    def list_projects(self):
        """List all projects"""
        
        self.cursor.execute("""
            SELECT 
                p.project_name,
                p.description,
                COUNT(f.file_id) as file_count,
                STRING_AGG(DISTINCT f.language, ', ') as languages
            FROM projects p
            LEFT JOIN files f ON p.project_id = f.project_id
            GROUP BY p.project_id, p.project_name, p.description
        """)
        
        results = self.cursor.fetchall()
        
        print("PROJECTS IN DATABASE")
        print("="*80)
        
        headers = ['Project', 'Description', 'Files', 'Languages']
        print(tabulate(results, headers=headers, tablefmt='grid'))
        print()
    
    def close(self):
        self.cursor.close()
        self.conn.close()

def main():
    import sys
    
    try:
        query = ImprovedASTQuery()
    except Exception as e:
        print(f"❌ Connection failed: {e}")
        return
    
    if len(sys.argv) > 1:
        command = sys.argv[1]
        
        if command == 'search' and len(sys.argv) > 2:
            pattern = sys.argv[2]
            project = sys.argv[3] if len(sys.argv) > 3 else None
            query.search_with_line_numbers(pattern, project)
        
        elif command == 'routes' and len(sys.argv) > 2:
            path = sys.argv[2]
            project = sys.argv[3] if len(sys.argv) > 3 else None
            query.search_routes(path, project)
        
        elif command == 'functions' and len(sys.argv) > 2:
            func_name = sys.argv[2]
            project = sys.argv[3] if len(sys.argv) > 3 else None
            query.search_functions(func_name, project)
        
        elif command == 'list':
            query.list_projects()
        
        else:
            print("Usage:")
            print("  python improved_query_ast.py search <pattern> [project]")
            print("  python improved_query_ast.py routes <path> [project]")
            print("  python improved_query_ast.py functions <name> [project]")
            print("  python improved_query_ast.py list")
            print()
            print("Examples:")
            print("  python improved_query_ast.py search 'api/Users'")
            print("  python improved_query_ast.py routes '/api/Feedbacks'")
            print("  python improved_query_ast.py functions 'login' juice-shop")
    
    else:
        # Interactive mode
        query.list_projects()
        
        print("\nCOMMANDS:")
        print("  1. Search pattern with line numbers")
        print("  2. Search routes")
        print("  3. Search functions")
        print()
        
        choice = input("Choose (1-3): ").strip()
        
        if choice == '1':
            pattern = input("Search pattern: ")
            query.search_with_line_numbers(pattern)
        
        elif choice == '2':
            path = input("Route path pattern: ")
            query.search_routes(path)
        
        elif choice == '3':
            func = input("Function name pattern: ")
            query.search_functions(func)
    
    query.close()

if __name__ == "__main__":
    main()