import psycopg2
import json
import os
from tabulate import tabulate
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class WorkingASTQuery:
    """
    Working AST query with proper SQL parameter handling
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
        
        print(f"✅ Connected to {database} at {host}")
        print()
    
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
    
    def search_routes(self, path_pattern=None, project=None):
        """Search for routes"""
        
        print("SEARCHING ROUTES")
        if path_pattern:
            print(f"Pattern: '{path_pattern}'")
        if project:
            print(f"Project: '{project}'")
        print("="*80)
        
        # Simple query without placeholders in WHERE clause
        query = """
            SELECT 
                p.project_name,
                f.filepath,
                f.ast_json
            FROM files f
            JOIN projects p ON f.project_id = p.project_id
            WHERE (
                f.ast_json::text LIKE '%app.get%'
                OR f.ast_json::text LIKE '%app.post%'
                OR f.ast_json::text LIKE '%app.put%'
                OR f.ast_json::text LIKE '%app.delete%'
                OR f.ast_json::text LIKE '%router.get%'
                OR f.ast_json::text LIKE '%router.post%'
            )
        """
        
        params = []
        
        if path_pattern:
            query += " AND f.ast_json::text LIKE %s"
            params.append(f'%{path_pattern}%')
        
        if project:
            query += " AND p.project_name = %s"
            params.append(project)
        
        query += " LIMIT 50"
        
        print(f"DEBUG: Number of parameters: {len(params)}")
        
        # Execute
        if params:
            self.cursor.execute(query, tuple(params))
        else:
            self.cursor.execute(query)
        
        results = self.cursor.fetchall()
        
        if not results:
            print("❌ No route files found")
            return
        
        print(f"Found {len(results)} file(s) with routes")
        print()
        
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
            print(f"\\nFound {len(all_routes)} route(s)")
        else:
            print("❌ No routes found")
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
                                    
                                    if len(args) > 0 and args[0].get('type') == 'string':
                                        path = args[0].get('text', '').strip('"\\'')
                                    
                                    if len(args) > 1:
                                        handler = args[1].get('text', '')[:50]
                            
                            if path:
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
    
    def search_with_line_numbers(self, pattern, project=None):
        """Search AST and show exact line numbers"""
        
        print(f"SEARCHING FOR: '{pattern}'")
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
        
        self.cursor.execute(query, tuple(params))
        results = self.cursor.fetchall()
        
        if not results:
            print(f"❌ Pattern '{pattern}' not found")
            return
        
        print(f"Found in {len(results)} file(s)")
        print()
        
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
            print(f"\\nTotal matches: {len(all_matches)}")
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
                        node_text.replace('\\n', ' ')[:80]
                    ))
                
                for child in node.get('children', []):
                    traverse(child)
        
        traverse(ast_json)
        
        unique_matches = list(set(matches))
        unique_matches.sort(key=lambda x: x[0])
        
        return unique_matches
    
    def get_statistics(self):
        """Get database statistics"""
        
        print("DATABASE STATISTICS")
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
        
        print("\\nFiles by language:")
        for lang, count in self.cursor.fetchall():
            print(f"  {lang}: {count}")
        
        print("="*80)
    
    def close(self):
        self.cursor.close()
        self.conn.close()


def main():
    import sys
    
    try:
        query = WorkingASTQuery()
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
        
        elif command == 'stats':
            query.get_statistics()
        
        else:
            print("Usage:")
            print("  python working_query_ast.py list")
            print("  python working_query_ast.py search <pattern> [project]")
            print("  python working_query_ast.py routes [path] [project]")
            print("  python working_query_ast.py stats")
            print()
            print("Examples:")
            print("  python working_query_ast.py search 'api/Users'")
            print("  python working_query_ast.py routes '/api/Feedbacks'")
            print("  python working_query_ast.py routes")
    
    else:
        # Interactive mode
        query.list_projects()
        
        print("\\nCOMMANDS:")
        print("  1. Search with line numbers")
        print("  2. Search routes")
        print("  3. Statistics")
        print()
        
        choice = input("Choose (1-3): ").strip()
        
        if choice == '1':
            pattern = input("Search pattern: ")
            query.search_with_line_numbers(pattern)
        
        elif choice == '2':
            path = input("Route path (or Enter for all): ").strip() or None
            query.search_routes(path)
        
        elif choice == '3':
            query.get_statistics()
    
    query.close()


if __name__ == "__main__":
    main()