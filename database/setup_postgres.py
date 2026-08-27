import psycopg2
from psycopg2 import sql
from dotenv import load_dotenv
import getpass
import os

def create_database():
    """
    Create PostgreSQL database for AST storage
    """

    print("="*80)
    print("PostgreSQL Database Setup for AST Storage")
    print("="*80)
    print()

    # Load credentials from .env file
    load_dotenv(os.path.join(os.path.dirname(__file__), '.env'))

    # Read connection details from .env, prompt only if a value is missing
    host = os.getenv("DB_HOST", "localhost")
    port = os.getenv("DB_PORT", "5432")
    admin_user = os.getenv("DB_USER", "postgres")
    admin_password = os.getenv("DB_PASSWORD", "")
    db_name = os.getenv("DB_NAME", "ast_database")

    if not admin_password:
        admin_password = getpass.getpass("PostgreSQL admin password (DB_PASSWORD not set in .env): ")

    print("\nConnecting to PostgreSQL...")
    
    try:
        # Connect to default postgres database to create new database
        conn = psycopg2.connect(
            host=host,
            port=port,
            user=admin_user,
            password=admin_password,
            database="postgres"
        )
        conn.autocommit = True
        cursor = conn.cursor()
        
        # Check if database exists
        cursor.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s",
            (db_name,)
        )
        
        if cursor.fetchone():
            print(f"\n⚠️  Database '{db_name}' already exists.")
            overwrite = input("Drop and recreate? (yes/no): ").strip().lower()
            
            if overwrite == 'yes':
                print(f"Dropping database '{db_name}'...")
                cursor.execute(sql.SQL("DROP DATABASE {}").format(
                    sql.Identifier(db_name)
                ))
                print("✅ Database dropped")
            else:
                print("Using existing database")
                cursor.close()
                conn.close()
                return host, port, admin_user, admin_password, db_name
        
        # Create database
        print(f"\nCreating database '{db_name}'...")
        cursor.execute(sql.SQL("CREATE DATABASE {}").format(
            sql.Identifier(db_name)
        ))
        
        print("✅ Database created successfully")
        
        cursor.close()
        conn.close()
        
        # Connect to new database and create schema
        print("\nCreating tables and indexes...")
        create_schema(host, port, admin_user, admin_password, db_name)
        
        print("\n✅ Setup complete!")
        print(f"\nConnection details saved to: db_config.txt")
        
        # Save connection details
        with open('db_config.txt', 'w') as f:
            f.write(f"host={host}\n")
            f.write(f"port={port}\n")
            f.write(f"user={admin_user}\n")
            f.write(f"database={db_name}\n")
            f.write("# password not saved for security\n")
        
        return host, port, admin_user, admin_password, db_name
        
    except psycopg2.Error as e:
        print(f"\n❌ Error: {e}")
        return None

def create_schema(host, port, user, password, database):
    """
    Create database schema for AST storage
    """
    
    conn = psycopg2.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        database=database
    )
    
    cursor = conn.cursor()
    
    # Enable JSON support
    cursor.execute("CREATE EXTENSION IF NOT EXISTS btree_gin;")
    
    # Table 1: Projects
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS projects (
            project_id SERIAL PRIMARY KEY,
            project_name VARCHAR(255) UNIQUE NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    
    # Table 2: Files
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS files (
            file_id SERIAL PRIMARY KEY,
            project_id INTEGER REFERENCES projects(project_id) ON DELETE CASCADE,
            filepath TEXT NOT NULL,
            language VARCHAR(50),
            file_size INTEGER,
            line_count INTEGER,
            ast_json JSONB,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(project_id, filepath)
        );
    """)
    
    # Table 3: Functions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS functions (
            function_id SERIAL PRIMARY KEY,
            file_id INTEGER REFERENCES files(file_id) ON DELETE CASCADE,
            function_name TEXT NOT NULL,
            function_type VARCHAR(50),
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            parameters TEXT[],
            is_async BOOLEAN DEFAULT FALSE,
            is_exported BOOLEAN DEFAULT FALSE,
            complexity INTEGER,
            calls TEXT[],
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    
    # Table 4: Routes
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS routes (
            route_id SERIAL PRIMARY KEY,
            file_id INTEGER REFERENCES files(file_id) ON DELETE CASCADE,
            method VARCHAR(10) NOT NULL,
            path TEXT NOT NULL,
            handler_function VARCHAR(255),
            line_number INTEGER NOT NULL,
            middleware TEXT[],
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    
    # Table 5: Function Calls
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS function_calls (
            call_id SERIAL PRIMARY KEY,
            caller_function_id INTEGER REFERENCES functions(function_id) ON DELETE CASCADE,
            callee_name TEXT NOT NULL,
            call_line INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    
    # Table 6: Vulnerabilities (for storing DAST findings)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            vuln_id SERIAL PRIMARY KEY,
            route_id INTEGER REFERENCES routes(route_id) ON DELETE CASCADE,
            vuln_type VARCHAR(100) NOT NULL,
            severity VARCHAR(20),
            description TEXT,
            payload TEXT,
            discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            verified BOOLEAN DEFAULT FALSE
        );
    """)

    # Table 7: Project Metadata (framework/routing level analysis)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS project_metadata (
            metadata_id SERIAL PRIMARY KEY,
            project_id INTEGER UNIQUE REFERENCES projects(project_id) ON DELETE CASCADE,
            routing_style VARCHAR(64),
            routing_files JSONB DEFAULT '[]'::jsonb,
            routing_reason TEXT,
            routing_evidence JSONB DEFAULT '[]'::jsonb,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    
    # Create indexes for fast queries
    print("Creating indexes...")
    
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_filepath ON files(filepath);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_language ON files(language);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_files_ast_json ON files USING GIN(ast_json);")
    
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_functions_name ON functions(function_name);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_functions_file ON functions(file_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_functions_calls ON functions USING GIN(calls);")
    
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_routes_path ON routes(path);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_routes_method ON routes(method);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_routes_file ON routes(file_id);")
    
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_function_calls_caller ON function_calls(caller_function_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_function_calls_callee ON function_calls(callee_name);")
    
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulns_route ON vulnerabilities(route_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulns_type ON vulnerabilities(vuln_type);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_project_metadata_project ON project_metadata(project_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_project_metadata_style ON project_metadata(routing_style);")
    
    conn.commit()
    
    print("✅ Schema created successfully")
    print("\nTables created:")
    print("  1. projects - Project metadata")
    print("  2. files - Source files and ASTs (JSONB)")
    print("  3. functions - Function definitions")
    print("  4. routes - HTTP routes/endpoints")
    print("  5. function_calls - Call graph relationships")
    print("  6. vulnerabilities - Security findings")
    print("  7. project_metadata - Routing and project-level metadata")
    
    cursor.close()
    conn.close()

if __name__ == "__main__":
    create_database()