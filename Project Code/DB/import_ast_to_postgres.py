import psycopg2
from psycopg2.extras import Json
from dotenv import load_dotenv
import json
import getpass
import os

class FixedASTPostgresImporter:
    """
    Fixed AST importer with better filepath matching
    """
    
    def __init__(self, host, port, user, password, database):
        """Connect to PostgreSQL"""
        
        self.conn = psycopg2.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=database
        )
        self.cursor = self.conn.cursor()
        
        # Cache file_id mappings
        self.filepath_to_id = {}
        
        print("✅ Connected to PostgreSQL")
    
    def get_project_id(self, project_name):
        """Get project ID"""
        self.cursor.execute(
            "SELECT project_id FROM projects WHERE project_name = %s",
            (project_name,)
        )
        result = self.cursor.fetchone()
        return result[0] if result else None
    
    def build_filepath_cache(self, project_id):
        """Build cache of filepath to file_id mappings"""
        
        print("\nBuilding filepath cache...")
        
        self.cursor.execute(
            "SELECT file_id, filepath FROM files WHERE project_id = %s",
            (project_id,)
        )
        
        for file_id, filepath in self.cursor.fetchall():
            # Store both original and normalized paths
            self.filepath_to_id[filepath] = file_id
            
            # Also store basename for quick lookup
            basename = os.path.basename(filepath)
            if basename not in self.filepath_to_id:
                self.filepath_to_id[basename] = file_id
        
        print(f"✅ Cached {len(self.filepath_to_id)} filepath mappings")
    
    def find_file_id(self, filepath):
        """Find file_id for a filepath"""
        
        # Try exact match
        if filepath in self.filepath_to_id:
            return self.filepath_to_id[filepath]
        
        # Try basename
        basename = os.path.basename(filepath)
        if basename in self.filepath_to_id:
            return self.filepath_to_id[basename]
        
        # Try partial match
        for cached_path, file_id in self.filepath_to_id.items():
            if basename in cached_path or filepath in cached_path:
                return file_id
        
        return None
    
    def import_routes(self, routes, project_id):
        """Import routes"""
        
        print(f"\nImporting {len(routes)} routes...")
        
        self.build_filepath_cache(project_id)
        
        imported = 0
        skipped = 0
        
        for route in routes:
            try:
                file_id = self.find_file_id(route['file'])
                
                if not file_id:
                    skipped += 1
                    continue
                
                # Insert route
                self.cursor.execute(
                    """
                    INSERT INTO routes (file_id, method, path, handler_function, line_number)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (
                        file_id,
                        route['method'],
                        route['path'],
                        route.get('handler_preview', '')[:255],
                        route['line']
                    )
                )
                
                imported += 1
                
                if imported % 100 == 0:
                    self.conn.commit()
            
            except Exception as e:
                print(f"  ⚠️  Error importing route {route.get('method')} {route.get('path')}: {e}")
                skipped += 1
        
        self.conn.commit()
        
        print(f"✅ Imported {imported} routes")
        if skipped > 0:
            print(f"⚠️  Skipped {skipped} routes (file not found)")
        
        return imported
    
    def import_functions(self, functions, project_id):
        """Import functions"""
        
        print(f"\nImporting {len(functions)} functions...")
        
        if not self.filepath_to_id:
            self.build_filepath_cache(project_id)
        
        imported = 0
        skipped = 0
        
        for func_name, func_info in functions.items():
            try:
                file_id = self.find_file_id(func_info['file'])
                
                if not file_id:
                    skipped += 1
                    continue
                
                # Insert function
                self.cursor.execute(
                    """
                    INSERT INTO functions 
                    (file_id, function_name, function_type, start_line, end_line, calls)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        file_id,
                        func_name[:255],  # Truncate if too long
                        func_info.get('type', 'unknown'),
                        func_info['line'],
                        func_info['line'] + 20,  # Estimate
                        func_info.get('calls', [])
                    )
                )
                
                imported += 1
                
                if imported % 100 == 0:
                    self.conn.commit()
            
            except Exception as e:
                # Skip duplicate or error
                skipped += 1
        
        self.conn.commit()
        
        print(f"✅ Imported {imported} functions")
        if skipped > 0:
            print(f"⚠️  Skipped {skipped} functions")
        
        return imported
    
    def import_call_graph(self, call_graph_file, project_name):
        """Import call graph"""
        
        print(f"\nLoading call graph from {call_graph_file}...")
        
        with open(call_graph_file, 'r', encoding='utf-8') as f:
            cg = json.load(f)
        
        routes = cg.get('routes', [])
        functions = cg.get('functions', {})
        calls = cg.get('calls', [])
        
        print(f"Found:")
        print(f"  - {len(routes)} routes")
        print(f"  - {len(functions)} functions")
        print(f"  - {len(calls)} calls")
        
        project_id = self.get_project_id(project_name)
        
        if not project_id:
            print(f"❌ Project '{project_name}' not found")
            return
        
        # Import routes
        routes_imported = self.import_routes(routes, project_id)
        
        # Import functions
        functions_imported = self.import_functions(functions, project_id)
        
        return routes_imported, functions_imported
    
    def get_statistics(self):
        """Get database statistics"""
        
        stats = {}
        
        self.cursor.execute("SELECT COUNT(*) FROM projects")
        stats['projects'] = self.cursor.fetchone()[0]
        
        self.cursor.execute("SELECT COUNT(*) FROM files")
        stats['files'] = self.cursor.fetchone()[0]
        
        self.cursor.execute("SELECT COUNT(*) FROM functions")
        stats['functions'] = self.cursor.fetchone()[0]
        
        self.cursor.execute("SELECT COUNT(*) FROM routes")
        stats['routes'] = self.cursor.fetchone()[0]
        
        self.cursor.execute("SELECT COUNT(*) FROM function_calls")
        stats['calls'] = self.cursor.fetchone()[0]
        
        # Additional stats
        self.cursor.execute("SELECT COUNT(DISTINCT language) FROM files")
        stats['languages'] = self.cursor.fetchone()[0]
        
        self.cursor.execute("SELECT language, COUNT(*) FROM files GROUP BY language")
        stats['by_language'] = dict(self.cursor.fetchall())
        
        return stats
    
    def close(self):
        """Close connection"""
        self.cursor.close()
        self.conn.close()

def main():
    print("="*80)
    print("Fixed AST PostgreSQL Importer")
    print("="*80)
    print()

    # Load credentials from .env file in the same directory as this script
    load_dotenv(os.path.join(os.path.dirname(__file__), '.env'))

    # Read connection details from .env, prompt only if a value is missing
    host = os.getenv("DB_HOST", "localhost")
    port = os.getenv("DB_PORT", "5432")
    user = os.getenv("DB_USER", "postgres")
    password = os.getenv("DB_PASSWORD", "")
    database = os.getenv("DB_NAME", "ast_database")

    if not password:
        password = getpass.getpass("PostgreSQL password (DB_PASSWORD not set in .env): ")

    call_graph_file = "../Filebase/working_call_graph.json"
    project_name = "juice-shop"

    print(f"Connecting to {user}@{host}:{port}/{database}...")

    # Create importer
    importer = FixedASTPostgresImporter(host, port, user, password, database)

    # Import call graph
    if os.path.exists(call_graph_file):
        routes_count, funcs_count = importer.import_call_graph(call_graph_file, project_name)
    else:
        print(f"\n❌ Call graph file not found: {call_graph_file}")
        return
    
    # Show statistics
    stats = importer.get_statistics()
    
    print(f"\n{'='*80}")
    print("DATABASE STATISTICS")
    print(f"{'='*80}")
    print(f"Projects: {stats['projects']}")
    print(f"Files: {stats['files']}")
    print(f"Functions: {stats['functions']}")
    print(f"Routes: {stats['routes']}")
    print(f"Languages: {stats['languages']}")
    print()
    print("Files by language:")
    for lang, count in stats['by_language'].items():
        print(f"  {lang}: {count}")
    print(f"{'='*80}")
    
    importer.close()
    
    print("\n✅ Import complete!")

if __name__ == "__main__":
    main()