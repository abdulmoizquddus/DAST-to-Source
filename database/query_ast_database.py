import psycopg2
import json
import os
from tabulate import tabulate
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class FixedASTQuery:
    """
    Fixed AST query with proper SQL parameter handling
    """
    
    def __init__(self):
        """Connect using environment variables"""
        
        host = os.getenv('DB_HOST', 'localhost')
        port = os.getenv('DB_PORT', '5432')
        user = os.getenv('DB_USER', 'postgres')
        password = os.getenv('DB_PASSWORD')
        database = os.getenv('DB_NAME', 'ast_database')
        
        if not password:
            print("❌ DB_PASSWORD not found in .env file")
            raise Exception("Missing database password")
        
        self.conn = psycopg2.connect(
            host=host, port=port, user=user,
            password=password, database=database
        )
        self.cursor = self.conn.cursor()
        
        print(f"✅ Connected to {database} at {host}\n")
    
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
    
    def search_with_line_numbers(self, pattern, project=None):
        """Search AST and show exact line numbers"""
        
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
        
        query += " ORDER BY p.project_name, f.filepath LIMIT 50"
        
        self.cursor.execute(query, params)
        results = self.cursor.fetchall()
        
        if not results:
            print(f"❌ Pattern '{pattern}' not found")
            return
        
        print(f"Found in {len(results)} file(s)\n")
        
        all_matches = []
        
        for project_name, filepath, language, ast_json in results:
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
            print("Pattern found in files but not in specific AST nodes")
    
    def find_pattern_in_ast(self, ast_json, pattern):
        """Find pattern in AST with line numbers"""
        
        matches = []
        pattern_lower = pattern.lower()
        
        def traverse(node):
            if isinstance(node, dict):
                node_type = node.get('type', '')
                node_text = node.get('text', '')
                
                if pattern_lower in node_text.lower():
                    line_num = node.get('start', {}).get('row', 0) + 1
                    
                    matches.append((
                        line_num,
                        node_type,
                        node_text.replace('\n', ' ')[:80]
                    ))
                
                for child in node.get('children', []):
                    traverse(child)
        
        traverse(ast_json)
        
        unique_matches = list(set(matches))
        unique_matches.sort(key=lambda x: x[0])
        
        return unique_matches
    
    def search_routes(self, path_pattern=None, project=None):
        """Search for routes - FIXED VERSION"""
        
        print(f"\nSEARCHING ROUTES")
        if path_pattern:
            print(f"Pattern: '{path_pattern}'")
        print("="*80)
        
        # Build query dynamically
        query = """
            SELECT 
                p.project_name,
                f.filepath,
                f.ast_json
            FROM files f
            JOIN projects p ON f.project_id = p.project_id
            WHERE (
                f.ast_json::text ILIKE '%app.get%'
                OR f.ast_json::text ILIKE '%app.post%'
                OR f.ast_json::text ILIKE '%app.put%'
                OR f.ast_json::text ILIKE '%app.delete%'
                OR f.ast_json::text ILIKE '%router.get%'
                OR f.ast_json::text ILIKE '%router.post%'
                OR f.ast_json::text ILIKE '%router.put%'
                OR f.ast_json::text ILIKE '%router.delete%'
            )
        """
        
        params = []
        
        # Add path filter if provided
        if path_pattern:
            query += " AND f.ast_json::text ILIKE %s"
            params.append(f'%{path_pattern}%')
        
        # Add project filter if provided
        if project:
            query += " AND p.project_name = %s"
            params.append(project)
        
        query += " LIMIT 50"
        
        # Execute with proper params
        if params:
            self.cursor.execute(query, params)
        else:
            self.cursor.execute(query)
        
        results = self.cursor.fetchall()
        
        if not results:
            print(f"❌ No route files found")
            return
        
        print(f"Found {len(results)} file(s) with routes\n")
        
        all_routes = []
        
        for project_name, filepath, ast_json in results:
            routes = self.extract_routes_from_ast(ast_json, path_pattern)
            
            for route in routes:
                all_routes.append([
                    project_name,
                    os.path.basename(filepath),
                    route['method'],
                    route['path'],
                    route['line'],
                    route['handler'][:40] if route['handler'] else 'inline'
                ])
        
        if all_routes:
            headers = ['Project', 'File', 'Method', 'Path', 'Line', 'Handler']
            print(tabulate(all_routes, headers=headers, tablefmt='grid'))
            print(f"\nFound {len(all_routes)} route(s)")
        else:
            print(f"❌ No routes found")
            if path_pattern:
                print(f"   (No routes matching '{path_pattern}')")
    
    def extract_routes_from_ast(self, ast_json, path_filter=None):
        """Extract routes from AST"""
        
        routes = []
        
        def traverse(node):
            if isinstance(node, dict):
                node_type = node.get('type', '')
                
                if node_type == 'call_expression':
                    text = node.get('text', '')
                    
                    for method in ['get', 'post', 'put', 'delete', 'patch']:
                        if f'.{method}(' in text.lower():
                            path = None
                            handler = None
                            
                            for child in node.get('children', []):
                                if child.get('type') == 'arguments':
                                    args = [c for c in child.get('children', []) 
                                           if c.get('type') not in [',', '(', ')']]
                                    
                                    # First arg: path
                                    if len(args) > 0 and args[0].get('type') == 'string':
                                        path = args[0].get('text', '').strip('"\'')
                                    
                                    # Second+ args: handlers
                                    if len(args) > 1:
                                        handler = args[1].get('text', '')[:50]
                            
                            if path:
                                # Apply filter
                                if path_filter is None or path_filter.lower() in path.lower():
                                    routes.append({
                                        'method': method.upper(),
                                        'path': path,
                                        'line': node.get('start', {}).get('row', 0) + 1,
                                        'handler': handler
                                    })
                
                for child in node.get('children', []):
                    traverse(child)
        
        traverse(ast_json)
        return routes
    
    def search_functions(self, function_pattern, project=None):
        """Search for functions"""
        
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
        
        if not results:
            print(f"❌ No functions found matching '{function_pattern}'")
            return
        
        all_functions = []
        
        for project_name, filepath, ast_json in results:
            functions = self.extract_functions_from_ast(ast_json, function_pattern)
            
            for func in functions:
                all_functions.append([
                    project_name,
                    os.path.basename(filepath),
                    func['name'],
                    func['type'],
                    func['line'],
                    ', '.join(func['params'][:3]) if func['params'] else 'none'
                ])
        
        if all_functions:
            headers = ['Project', 'File', 'Function', 'Type', 'Line', 'Parameters']
            print(tabulate(all_functions, headers=headers, tablefmt='grid'))
            print(f"\nFound {len(all_functions)} function(s)")
        else:
            print(f"❌ No functions found")
    
    def extract_functions_from_ast(self, ast_json, name_filter=None):
        """Extract functions from AST"""
        
        functions = []
        
        def traverse(node):
            if isinstance(node, dict):
                node_type = node.get('type', '')
                
                function_types = [
                    'function_declaration', 'function_definition',
                    'method_definition', 'arrow_function',
                    'function_expression'
                ]
                
                if node_type in function_types:
                    func_name = 'anonymous'
                    params = []
                    
                    for child in node.get('children', []):
                        if child.get('type') in ['identifier', 'property_identifier']:
                            func_name = child.get('text', 'anonymous')
                        
                        elif child.get('type') in ['formal_parameters', 'parameters']:
                            for param in child.get('children', []):
                                if param.get('type') in ['identifier', 'required_parameter']:
                                    param_text = param.get('text', '')
                                    if param_text and param_text not in [',', '(', ')']:
                                        params.append(param_text)
                    
                    if name_filter is None or name_filter.lower() in func_name.lower():
                        functions.append({
                            'name': func_name,
                            'type': node_type,
                            'line': node.get('start', {}).get('row', 0) + 1,
                            'params': params
                        })
                
                for child in node.get('children', []):
                    traverse(child)
        
        traverse(ast_json)
        return functions
    
    def get_statistics(self):
        """Get database statistics"""
        
        print("\nDATABASE STATISTICS")
        print("="*80)
        
        self.cursor.execute("SELECT COUNT(*) FROM projects")
        print(f"Projects: {self.cursor.fetchone()[0]}")
        
        self.cursor.execute("SELECT COUNT(*) FROM files")
        print(f"Files: {self.cursor.fetchone()[0]}")
        
        self.cursor.execute("SELECT COUNT(*) FROM functions")
        print(f"Functions: {self.cursor.fetchone()[0]}")
        
        self.cursor.execute("SELECT COUNT(*) FROM routes")
        print(f"Routes: {self.cursor.fetchone()[0]}")
        
        self.cursor.execute("""
            SELECT language, COUNT(*) 
            FROM files 
            GROUP BY language 
            ORDER BY COUNT(*) DESC
        """)
        
        print("\nFiles by language:")
        for lang, count in self.cursor.fetchall():
            print(f"  {lang}: {count}")
        
        print("="*80)

    def get_project_metadata(self, project=None):
        """Get routing/project metadata stored in project_metadata table"""

        print("\nPROJECT METADATA")
        print("="*80)

        query = """
            SELECT
                p.project_name,
                pm.routing_style,
                pm.routing_files,
                pm.routing_reason,
                pm.routing_evidence,
                pm.updated_at
            FROM project_metadata pm
            JOIN projects p ON pm.project_id = p.project_id
        """

        params = []
        if project:
            query += " WHERE p.project_name = %s"
            params.append(project)

        query += " ORDER BY p.project_name"

        try:
            self.cursor.execute(query, params)
            results = self.cursor.fetchall()
        except psycopg2.errors.UndefinedTable:
            self.conn.rollback()
            print("❌ Table 'project_metadata' does not exist yet.")
            print("   Run agent1.py once with metadata storage enabled, or run setup_postgres.py.")
            return

        if not results:
            if project:
                print(f"❌ No metadata found for project '{project}'")
            else:
                print("❌ No project metadata found")
            return

        rows = []
        for project_name, style, files, reason, evidence, updated_at in results:
            files_text = ', '.join(files) if files else 'Unknown'
            evidence_count = len(evidence) if isinstance(evidence, list) else 0
            rows.append([
                project_name,
                style or 'Unknown',
                files_text,
                reason or '',
                evidence_count,
                str(updated_at)
            ])

        headers = ['Project', 'Routing Style', 'Routing Files', 'Reason', 'Evidence Items', 'Updated At']
        print(tabulate(rows, headers=headers, tablefmt='grid'))
        print()

    def fetch_project_metadata(self, project=None):
        """Return project metadata as structured rows (no printing)."""

        query = """
            SELECT
                p.project_name,
                pm.routing_style,
                pm.routing_files,
                pm.routing_reason,
                pm.routing_evidence,
                pm.updated_at
            FROM project_metadata pm
            JOIN projects p ON pm.project_id = p.project_id
        """

        params = []
        if project:
            query += " WHERE p.project_name = %s"
            params.append(project)

        query += " ORDER BY p.project_name"

        try:
            self.cursor.execute(query, params)
            results = self.cursor.fetchall()
        except psycopg2.errors.UndefinedTable:
            self.conn.rollback()
            return {"error": "project_metadata table does not exist."}

        rows = []
        for project_name, style, files, reason, evidence, updated_at in results:
            rows.append(
                {
                    "project_name": project_name,
                    "routing_style": style or "Unknown",
                    "routing_files": files if isinstance(files, list) else [],
                    "routing_reason": reason or "",
                    "routing_evidence": evidence if isinstance(evidence, list) else [],
                    "updated_at": str(updated_at),
                }
            )

        return {"rows": rows}
    
    def close(self):
        self.cursor.close()
        self.conn.close()

def main():
    import sys
    
    try:
        query = FixedASTQuery()
    except Exception as e:
        print(f"❌ Connection failed: {e}")
        return
    
    if len(sys.argv) > 1:
        command = sys.argv[1]
        
        if command == 'list':
            query.list_projects()
        
        elif command == 'search' and len(sys.argv) > 2:
            pattern = sys.argv[2]
            project = sys.argv[3] if len(sys.argv) > 3 else None
            query.search_with_line_numbers(pattern, project)
        
        elif command == 'routes':
            path = sys.argv[2] if len(sys.argv) > 2 else None
            project = sys.argv[3] if len(sys.argv) > 3 else None
            query.search_routes(path, project)
        
        elif command == 'functions' and len(sys.argv) > 2:
            func_name = sys.argv[2]
            project = sys.argv[3] if len(sys.argv) > 3 else None
            query.search_functions(func_name, project)
        
        elif command == 'stats':
            query.get_statistics()

        elif command == 'metadata':
            project = sys.argv[2] if len(sys.argv) > 2 else None
            query.get_project_metadata(project)

        elif command == 'metadata_json':
            project = sys.argv[2] if len(sys.argv) > 2 else None
            payload = query.fetch_project_metadata(project)
            print(json.dumps(payload, ensure_ascii=False))
        
        else:
            print("Usage:")
            print("  python query_ast_database.py list")
            print("  python query_ast_database.py search <pattern> [project]")
            print("  python query_ast_database.py routes [path_pattern] [project]")
            print("  python query_ast_database.py functions <name> [project]")
            print("  python query_ast_database.py metadata [project]")
            print("  python query_ast_database.py metadata_json [project]")
            print("  python query_ast_database.py stats")
            print()
            print("Examples:")
            print("  python query_ast_database.py search 'api/Users'")
            print("  python query_ast_database.py routes '/api/Feedbacks'")
            print("  python query_ast_database.py metadata dvwa-master")
            print("  python query_ast_database.py functions 'login' juice-shop")
    
    else:
        # Interactive mode
        query.list_projects()
        
        print("\nCOMMANDS:")
        print("  1. Search with line numbers")
        print("  2. Search routes")
        print("  3. Search functions")
        print("  4. Project metadata")
        print("  5. Statistics")
        print()
        
        choice = input("Choose (1-5): ").strip()
        
        if choice == '1':
            pattern = input("Search pattern: ")
            query.search_with_line_numbers(pattern)
        
        elif choice == '2':
            path = input("Route path pattern (or Enter for all): ").strip() or None
            query.search_routes(path)
        
        elif choice == '3':
            func = input("Function name pattern: ")
            query.search_functions(func)
        
        elif choice == '4':
            project = input("Project name (or Enter for all): ").strip() or None
            query.get_project_metadata(project)

        elif choice == '5':
            query.get_statistics()
    
    query.close()

if __name__ == "__main__":
    main()