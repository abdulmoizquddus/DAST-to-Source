import psycopg2
from psycopg2.extras import Json
from dotenv import load_dotenv
import json
import getpass
import os
import sys

class UniversalProjectImporter:
    """
    Import any project (Juice Shop, DVWA, or any other) into PostgreSQL
    """
    
    def __init__(self, host='localhost', port='5432', user='postgres', password=None, database='ast_database'):
        """Connect to database"""
        
        if not password:
            password = getpass.getpass("PostgreSQL password: ")
        
        self.conn = psycopg2.connect(
            host=host, port=port, user=user,
            password=password, database=database
        )
        self.cursor = self.conn.cursor()
        self.filepath_to_id = {}
        
        print("✅ Connected to PostgreSQL\n")
    
    def create_or_get_project(self, project_name, description=""):
        """Create or get existing project"""
        
        # Check if exists
        self.cursor.execute(
            "SELECT project_id FROM projects WHERE project_name = %s",
            (project_name,)
        )
        
        result = self.cursor.fetchone()
        
        if result:
            print(f"📁 Project '{project_name}' already exists (ID: {result[0]})")
            
            overwrite = input("   Import into existing project? (yes/no) [yes]: ").strip().lower()
            if overwrite == '' or overwrite == 'yes':
                return result[0]
            else:
                new_name = input("   Enter new project name: ").strip()
                return self.create_or_get_project(new_name, description)
        
        # Create new
        self.cursor.execute(
            """
            INSERT INTO projects (project_name, description)
            VALUES (%s, %s)
            RETURNING project_id
            """,
            (project_name, description)
        )
        
        project_id = self.cursor.fetchone()[0]
        self.conn.commit()
        
        print(f"✅ Created project: {project_name} (ID: {project_id})")
        
        return project_id
    
    def import_ast_json(self, ast_file, project_id):
        """Import AST JSON file"""
        
        print(f"\n{'='*80}")
        print(f"IMPORTING AST: {ast_file}")
        print(f"{'='*80}\n")
        
        if not os.path.exists(ast_file):
            print(f"❌ File not found: {ast_file}")
            return False
        
        # Load ASTs
        with open(ast_file, 'r', encoding='utf-8') as f:
            asts = json.load(f)
        
        print(f"Found {len(asts)} files in AST JSON")
        
        # Detect languages
        languages = set()
        for filepath, data in asts.items():
            if isinstance(data, dict) and 'language' in data:
                languages.add(data['language'])
        
        print(f"Languages detected: {', '.join(languages) if languages else 'unknown'}")
        print()
        
        # Import files
        imported = 0
        skipped = 0
        
        for filepath, data in asts.items():
            try:
                # Get AST and language
                if isinstance(data, dict) and 'ast' in data:
                    ast = data['ast']
                    language = data.get('language', 'unknown')
                else:
                    ast = data
                    language = 'unknown'
                
                # Calculate stats
                line_count = ast.get('end', {}).get('row', 0) + 1 if ast else 0
                
                # Insert/update file
                self.cursor.execute(
                    """
                    INSERT INTO files (project_id, filepath, language, line_count, ast_json)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (project_id, filepath) 
                    DO UPDATE SET 
                        ast_json = EXCLUDED.ast_json,
                        line_count = EXCLUDED.line_count,
                        language = EXCLUDED.language,
                        updated_at = CURRENT_TIMESTAMP
                    RETURNING file_id
                    """,
                    (project_id, filepath, language, line_count, Json(ast))
                )
                
                file_id = self.cursor.fetchone()[0]
                self.filepath_to_id[filepath] = file_id
                
                imported += 1
                
                if imported % 50 == 0:
                    print(f"  ✅ Imported {imported}/{len(asts)}...")
                    self.conn.commit()
            
            except Exception as e:
                print(f"  ⚠️  Skipped {filepath}: {e}")
                skipped += 1
        
        self.conn.commit()
        
        print(f"\n✅ Import complete!")
        print(f"   Imported: {imported} files")
        print(f"   Skipped: {skipped} files")
        
        return imported > 0
    
    def import_call_graph(self, call_graph_file, project_id):
        """Import call graph if available"""
        
        if not os.path.exists(call_graph_file):
            print(f"\n⚠️  Call graph not found: {call_graph_file}")
            print("   Skipping call graph import")
            return
        
        print(f"\n{'='*80}")
        print(f"IMPORTING CALL GRAPH: {call_graph_file}")
        print(f"{'='*80}\n")
        
        with open(call_graph_file, 'r', encoding='utf-8') as f:
            cg = json.load(f)
        
        routes = cg.get('routes', [])
        functions = cg.get('functions', {})
        
        print(f"Found {len(routes)} routes, {len(functions)} functions")
        
        # Build filepath cache
        if not self.filepath_to_id:
            self.cursor.execute(
                "SELECT file_id, filepath FROM files WHERE project_id = %s",
                (project_id,)
            )
            
            for file_id, filepath in self.cursor.fetchall():
                self.filepath_to_id[filepath] = file_id
                basename = os.path.basename(filepath)
                if basename not in self.filepath_to_id:
                    self.filepath_to_id[basename] = file_id
        
        # Import routes
        route_count = 0
        for route in routes:
            file_id = self.find_file_id(route['file'])
            
            if file_id:
                try:
                    self.cursor.execute(
                        """
                        INSERT INTO routes (file_id, method, path, handler_function, line_number)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT DO NOTHING
                        """,
                        (file_id, route['method'], route['path'],
                         route.get('handler_preview', '')[:255], route['line'])
                    )
                    route_count += 1
                except:
                    pass
        
        # Import functions
        func_count = 0
        for func_name, func_info in functions.items():
            file_id = self.find_file_id(func_info['file'])
            
            if file_id:
                try:
                    self.cursor.execute(
                        """
                        INSERT INTO functions 
                        (file_id, function_name, function_type, start_line, end_line, calls)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (file_id, func_name[:255], func_info.get('type', 'unknown'),
                         func_info['line'], func_info['line'] + 20,
                         func_info.get('calls', []))
                    )
                    func_count += 1
                except:
                    pass
        
        self.conn.commit()
        
        print(f"✅ Imported {route_count} routes")
        print(f"✅ Imported {func_count} functions")
    
    def find_file_id(self, filepath):
        """Find file_id for filepath"""
        
        if filepath in self.filepath_to_id:
            return self.filepath_to_id[filepath]
        
        basename = os.path.basename(filepath)
        if basename in self.filepath_to_id:
            return self.filepath_to_id[basename]
        
        for cached_path, file_id in self.filepath_to_id.items():
            if basename in cached_path or filepath in cached_path:
                return file_id
        
        return None
    
    def get_project_stats(self, project_id):
        """Get statistics for a project"""
        
        stats = {}
        
        self.cursor.execute(
            "SELECT COUNT(*) FROM files WHERE project_id = %s",
            (project_id,)
        )
        stats['files'] = self.cursor.fetchone()[0]
        
        self.cursor.execute(
            "SELECT COUNT(*) FROM functions fn JOIN files f ON fn.file_id = f.file_id WHERE f.project_id = %s",
            (project_id,)
        )
        stats['functions'] = self.cursor.fetchone()[0]
        
        self.cursor.execute(
            "SELECT COUNT(*) FROM routes r JOIN files f ON r.file_id = f.file_id WHERE f.project_id = %s",
            (project_id,)
        )
        stats['routes'] = self.cursor.fetchone()[0]
        
        # Languages
        self.cursor.execute(
            "SELECT language, COUNT(*) FROM files WHERE project_id = %s GROUP BY language",
            (project_id,)
        )
        stats['languages'] = dict(self.cursor.fetchall())
        
        return stats
    
    def close(self):
        """Close connection"""
        self.cursor.close()
        self.conn.close()

def main():
    print("="*80)
    print("UNIVERSAL PROJECT IMPORTER")
    print("Import any codebase (Juice Shop, DVWA, etc.) into PostgreSQL")
    print("="*80)
    print()

    # Load credentials from .env file
    load_dotenv(os.path.join(os.path.dirname(__file__), '.env'))

    host = os.getenv("DB_HOST", "localhost")
    port = os.getenv("DB_PORT", "5432")
    user = os.getenv("DB_USER", "postgres")
    password = os.getenv("DB_PASSWORD", "")
    database = os.getenv("DB_NAME", "ast_database")

    if not password:
        password = getpass.getpass("PostgreSQL password (DB_PASSWORD not set in .env): ")

    importer = UniversalProjectImporter(host=host, port=port, user=user, password=password, database=database)
    
    # Get project details
    project_name = input("\nProject name (e.g., juice-shop, dvwa): ").strip()
    if not project_name:
        print("❌ Project name required")
        return
    
    description = input("Project description (optional): ").strip()
    
    # Create/get project
    project_id = importer.create_or_get_project(project_name, description)
    
    # Get AST file
    ast_file = input("\nAST JSON file path: ").strip()
    if not ast_file:
        print("❌ AST file path required")
        return
    
    # Import AST
    if not importer.import_ast_json(ast_file, project_id):
        print("❌ Failed to import AST")
        importer.close()
        return
    
    # Optional: Import call graph
    has_call_graph = input("\nDo you have a call graph file? (yes/no) [no]: ").strip().lower()
    
    if has_call_graph == 'yes':
        call_graph_file = input("Call graph JSON file path: ").strip()
        if call_graph_file:
            importer.import_call_graph(call_graph_file, project_id)
    
    # Show statistics
    stats = importer.get_project_stats(project_id)
    
    print(f"\n{'='*80}")
    print(f"PROJECT STATISTICS: {project_name}")
    print(f"{'='*80}")
    print(f"Files: {stats['files']}")
    print(f"Functions: {stats['functions']}")
    print(f"Routes: {stats['routes']}")
    print(f"\nLanguages:")
    for lang, count in stats['languages'].items():
        print(f"  {lang}: {count} files")
    print(f"{'='*80}")
    
    importer.close()
    
    print("\n✅ Import complete!")

if __name__ == "__main__":
    main()