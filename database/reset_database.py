import psycopg2
import getpass
import os
from dotenv import load_dotenv

def reset_database(host, port, user, password, database='ast_database'):
    """
    Delete all data from the database (keeping schema)
    """
    
    print("="*80)
    print("DATABASE RESET")
    print("="*80)
    print()
    print("⚠️  WARNING: This will delete ALL data from the database!")
    print("   Schema (tables, indexes) will be preserved.")
    print()
    
    confirm = input("Type 'DELETE ALL DATA' to confirm: ").strip()
    
    if confirm != "DELETE ALL DATA":
        print("❌ Cancelled")
        return False
    
    print("\nConnecting to database...")
    
    conn = psycopg2.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        database=database
    )
    
    cursor = conn.cursor()
    
    # Delete in correct order (respecting foreign keys)
    tables = [
        'vulnerabilities',
        'function_calls',
        'routes',
        'functions',
        'files',
        'projects'
    ]
    
    print("\nDeleting data from tables...")
    
    for table in tables:
        cursor.execute(f"DELETE FROM {table}")
        count = cursor.rowcount
        print(f"  ✅ Deleted {count} rows from {table}")
    
    # Reset sequences (auto-increment IDs)
    print("\nResetting ID sequences...")
    
    sequences = [
        'projects_project_id_seq',
        'files_file_id_seq',
        'functions_function_id_seq',
        'routes_route_id_seq',
        'function_calls_call_id_seq',
        'vulnerabilities_vuln_id_seq'
    ]
    
    for seq in sequences:
        try:
            cursor.execute(f"ALTER SEQUENCE {seq} RESTART WITH 1")
            print(f"  ✅ Reset {seq}")
        except Exception as e:
            print(f"  ⚠️  {seq}: {e}")
    
    conn.commit()
    
    print("\n✅ Database reset complete!")
    print("   All data deleted, schema preserved")
    
    cursor.close()
    conn.close()
    
    return True

def main():
    # Load credentials from .env file
    load_dotenv(os.path.join(os.path.dirname(__file__), '.env'))

    host = os.getenv("DB_HOST", "localhost")
    port = os.getenv("DB_PORT", "5432")
    user = os.getenv("DB_USER", "postgres")
    password = os.getenv("DB_PASSWORD", "")
    database = os.getenv("DB_NAME", "ast_database")

    if not password:
        password = getpass.getpass("PostgreSQL password (DB_PASSWORD not set in .env): ")

    if reset_database(host, port, user, password, database):
        print("\nYou can now import fresh data using:")
        print("  python import_any_project.py")

if __name__ == "__main__":
    main()