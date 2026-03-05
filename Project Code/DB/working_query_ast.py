import psycopg2
import json
import os
from tabulate import tabulate
from dotenv import load_dotenv
import argparse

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
    
    def list_routes_by_project(self, project=None):
        """List all routes, optionally filtered by project"""
        
        print("ROUTES")
        if project:
            print(f"Project: {project}")
        print("="*80)
        
        query = """
            SELECT 
                p.project_name,
                r.method,
                r.path,
                f.filepath,
                r.line_number,
                r.handler_function
            FROM routes r
            JOIN files f ON r.file_id = f.file_id
            JOIN projects p ON f.project_id = p.project_id
        """
        
        params = []
        
        if project:
            query += " WHERE p.project_name = %s"
            params.append(project)
        
        query += " ORDER BY p.project_name, r.path, r.method"
        
        if params:
            self.cursor.execute(query, tuple(params))
        else:
            self.cursor.execute(query)
        
        results = self.cursor.fetchall()
        
        if not results:
            print("❌ No routes found")
            if project:
                print(f"   (in project '{project}')")
            return
        
        headers = ['Project', 'Method', 'Path', 'File', 'Line', 'Handler']
        
        # Format results
        formatted = []
        for row in results:
            formatted.append([
                row[0],
                row[1],
                row[2],
                os.path.basename(row[3]),
                row[4],
                row[5][:40] if row[5] else 'N/A'
            ])
        
        print(tabulate(formatted, headers=headers, tablefmt='grid'))
        print(f"\\nTotal: {len(results)} route(s)")
    
    def search_routes(self, path_pattern=None, project=None, method=None):
        """Search for routes with filters"""
        
        print("SEARCHING ROUTES")
        if path_pattern:
            print(f"Pattern: '{path_pattern}'")
        if project:
            print(f"Project: '{project}'")
        if method:
            print(f"Method: {method}")
        print("="*80)
        
        # If we have routes in database, use them
        query = """
            SELECT 
                p.project_name,
                r.method,
                r.path,
                f.filepath,
                r.line_number,
                r.handler_function
            FROM routes r
            JOIN files f ON r.file_id = f.file_id
            JOIN projects p ON f.project_id = p.project_id
            WHERE 1=1
        """
        
        params = []
        
        if path_pattern:
            query += " AND r.path ILIKE %s"
            params.append(f'%{path_pattern}%')
        
        if project:
            query += " AND p.project_name = %s"
            params.append(project)
        
        if method:
            query += " AND r.method = %s"
            params.append(method.upper())
        
        query += " ORDER BY p.project_name, r.path, r.method LIMIT 100"
        
        if params:
            self.cursor.execute(query, tuple(params))
        else:
            self.cursor.execute(query)
        
        results = self.cursor.fetchall()
        
        if results:
            headers = ['Project', 'Method', 'Path', 'File', 'Line', 'Handler']
            
            formatted = []
            for row in results:
                formatted.append([
                    row[0],
                    row[1],
                    row[2],
                    os.path.basename(row[3]),
                    row[4],
                    row[5][:40] if row[5] else 'N/A'
                ])
            
            print(tabulate(formatted, headers=headers, tablefmt='grid'))
            print(f"\\nFound {len(results)} route(s)")
        else:
            print("❌ No routes found in database")
            print("\\nSearching in AST files instead...")
            self.search_routes_in_ast(path_pattern, project, method)
    
    def search_routes_in_ast(self, path_pattern=None, project=None, method=None):
        """Fallback: Search for routes in AST files"""
        
        query = """
            SELECT 
                p.project_name,
                f.filepath,
                f.ast_json
            FROM files f
            JOIN projects p ON f.project_id = p.project_id
            WHERE (
                f.ast_json::text LIKE '%%app.get%%'
                OR f.ast_json::text LIKE '%%app.post%%'
                OR f.ast_json::text LIKE '%%router.get%%'
                OR f.ast_json::text LIKE '%%router.post%%'
            )
        """
        
        params = []
        
        if project:
            query += " AND p.project_name = %s"
            params.append(project)
        
        query += " LIMIT 50"
        
        if params:
            self.cursor.execute(query, tuple(params))
        else:
            self.cursor.execute(query)
        
        results = self.cursor.fetchall()
        
        if not results:
            print("❌ No route files found")
            return
        
        all_routes = []
        
        for project_name, filepath, ast_json in results:
            routes = self.extract_routes_from_ast(ast_json, path_pattern, method)
            
            for route in routes:
                all_routes.append([
                    project_name,
                    route['method'],
                    route['path'],
                    os.path.basename(filepath),
                    route['line'],
                    route['handler'][:40] if route['handler'] else 'inline'
                ])
        
        if all_routes:
            headers = ['Project', 'Method', 'Path', 'File', 'Line', 'Handler']
            print(tabulate(all_routes, headers=headers, tablefmt='grid'))
            print(f"\\nFound {len(all_routes)} route(s)")
        else:
            print("❌ No routes found")
    
    def extract_routes_from_ast(self, ast_json, path_filter=None, method_filter=None):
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
                                        path = args[0].get('text', '').strip("\"'")
                                    
                                    if len(args) > 1:
                                        handler = args[1].get('text', '')[:50]
                            
                            if path:
                                # Apply filters
                                if path_filter and path_filter.lower() not in path.lower():
                                    continue
                                
                                if method_filter and method.upper() != method_filter.upper():
                                    continue
                                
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
        if project:
            print(f"Project: {project}")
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
    parser = argparse.ArgumentParser(
        description='Query AST Database',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # List all projects
  python working_query_ast.py list

  # List all routes
  python working_query_ast.py routes

  # List routes for specific project
  python working_query_ast.py routes -p juice-shop

  # Search routes by path
  python working_query_ast.py routes -s "/api/Feedbacks"

  # Search routes by path and project
  python working_query_ast.py routes -s "Feedbacks" -p juice-shop

  # Search routes by method
  python working_query_ast.py routes -m POST

  # Combined filters
  python working_query_ast.py routes -s "api/Users" -p juice-shop -m GET

  # Search AST for pattern
  python working_query_ast.py search -s "query" -p juice-shop

  # Get statistics
  python working_query_ast.py stats
        '''
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # List command
    subparsers.add_parser('list', help='List all projects')
    
    # Routes command
    routes_parser = subparsers.add_parser('routes', help='Search routes')
    routes_parser.add_argument('-s', '--search', help='Search pattern for route path')
    routes_parser.add_argument('-p', '--project', help='Filter by project name')
    routes_parser.add_argument('-m', '--method', choices=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'], 
                               help='Filter by HTTP method')
    
    # Search command
    search_parser = subparsers.add_parser('search', help='Search AST for pattern')
    search_parser.add_argument('-s', '--search', required=True, help='Search pattern')
    search_parser.add_argument('-p', '--project', help='Filter by project name')
    
    # Stats command
    subparsers.add_parser('stats', help='Show database statistics')
    
    args = parser.parse_args()
    
    try:
        query = WorkingASTQuery()
        
        if args.command == 'list':
            query.list_projects()
        
        elif args.command == 'routes':
            if args.search or args.project or args.method:
                query.search_routes(
                    path_pattern=args.search,
                    project=args.project,
                    method=args.method
                )
            else:
                # List all routes
                query.list_routes_by_project(project=args.project)
        
        elif args.command == 'search':
            query.search_with_line_numbers(
                pattern=args.search,
                project=args.project
            )
        
        elif args.command == 'stats':
            query.get_statistics()
        
        else:
            parser.print_help()
        
        query.close()
        
    except Exception as e:
        print(f"❌ Error: {e}")


if __name__ == "__main__":
    main()