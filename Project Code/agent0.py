import os
import json
import sys
import re
import subprocess
import boto3
from botocore.config import Config
from smolagents import CodeAgent, tool
from smolagents.models import Model, ChatMessage
from datetime import datetime

# 1. FORCE THE COLORS
os.environ["FORCE_COLOR"] = "1"

# 2. Setup Output
output_dir = "Filebase"
os.makedirs(output_dir, exist_ok=True)
log_filename = os.path.join(output_dir, f"agent0_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")

# 3. The "Format-Preserving" Tee
class OutputLogger:
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.log_file = open(filename, "w", encoding="utf-8")
        self.ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

    def write(self, message):
        self.terminal.write(message)
        self.log_file.write(self.ansi_escape.sub('', message))

    def flush(self):
        self.terminal.flush()
        self.log_file.flush()


logger = OutputLogger(log_filename)
sys.stdout = logger

PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"

# Paths (relative to agent0.py location)
PARSER_SCRIPT = "Tools/multi_language_ast_parser.py"
DB_DIR = os.path.abspath("Database")
DB_ENV_PATH = os.path.join(DB_DIR, ".env")


# BEDROCK MODEL WRAPPER
class BedrockModel(Model):
    def __init__(self):
        super().__init__()
        session = boto3.Session(profile_name=PROFILE_NAME)
        self.client = session.client(
            "bedrock-runtime",
            region_name=REGION,
            config=Config(read_timeout=600, connect_timeout=60),
        )

    def generate(self, messages, **kwargs):
        system_prompt = None
        bedrock_messages = []

        for m in messages:
            if m.role == "system":
                system_prompt = m.content
                continue
            if m.role not in ("user", "assistant"):
                continue
            bedrock_messages.append({
                "role": m.role,
                "content": m.content
            })

        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 5000,
            "temperature": 0,
            "messages": bedrock_messages,
        }

        if system_prompt:
            body["system"] = system_prompt

        response = self.client.invoke_model(
            modelId=MODEL_ID,
            body=json.dumps(body),
            contentType="application/json",
            accept="application/json",
        )

        result = json.loads(response["body"].read())
        text = result["content"][0]["text"]

        return ChatMessage(role="assistant", content=text)


# TOOLS

@tool
def list_dir(path: str) -> list:
    """
    List files and folders in a directory.

    Args:
        path (str): Directory path to inspect.

    Returns:
        list: Names of files and subdirectories.
    """
    if not os.path.isdir(path):
        return []
    return os.listdir(path)


@tool
def run_ast_parser(languages: list, directory: str, output_file: str) -> str:
    """
    Run multi_language_ast_parser.py to generate an AST JSON for the given codebase.

    Args:
        languages (list): List of language names detected in the codebase.
                          Valid names: php, python, javascript, typescript, java,
                          c, cpp, rust, go, ruby, c_sharp, swift, kotlin, scala,
                          perl, bash, sql, html, css, json, yaml, xml, r, lua,
                          haskell, ocaml, elixir, dart
        directory (str): Path to the codebase directory to parse.
        output_file (str): Path for the output AST JSON file.

    Returns:
        str: Parser output (stdout + stderr).
    """
    python_exe = sys.executable
    cmd = [python_exe, "-X", "utf8", PARSER_SCRIPT, "--languages"] + languages + [
        "--directory", directory,
        "--output", output_file,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=600)
    return (proc.stdout + proc.stderr).strip()


@tool
def setup_database() -> str:
    """
    Ensure the PostgreSQL database and schema exist.
    If the database already exists, does nothing and returns immediately.
    Reads DB credentials from Database/.env.

    Returns:
        str: Status message.
    """
    import psycopg2
    from psycopg2 import sql as pgsql
    from dotenv import load_dotenv

    load_dotenv(DB_ENV_PATH)
    host = os.getenv("DB_HOST", "localhost")
    port = int(os.getenv("DB_PORT", "5432"))
    user = os.getenv("DB_USER", "postgres")
    password = os.getenv("DB_PASSWORD", "")
    db_name = os.getenv("DB_NAME", "ast_database")

    # Check if DB already exists
    conn = psycopg2.connect(host=host, port=port, user=user, password=password, database="postgres")
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,))
    exists = cur.fetchone() is not None
    cur.close()
    conn.close()

    if exists:
        return f"Database '{db_name}' already exists. Skipping creation."

    # Create the database
    conn = psycopg2.connect(host=host, port=port, user=user, password=password, database="postgres")
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute(pgsql.SQL("CREATE DATABASE {}").format(pgsql.Identifier(db_name)))
    cur.close()
    conn.close()

    # Create schema using setup_postgres.py's create_schema function
    if DB_DIR not in sys.path:
        sys.path.insert(0, DB_DIR)
    from setup_postgres import create_schema
    create_schema(host, port, user, password, db_name)

    return f"Database '{db_name}' created and schema initialized successfully."


@tool
def import_ast_to_database(ast_file: str, project_name: str) -> str:
    """
    Import an AST JSON file into the PostgreSQL database.
    Creates the project if it doesn't exist; reuses it if it does (no data loss).
    Reads DB credentials from Database/.env.

    Args:
        ast_file (str): Path to the AST JSON file to import.
        project_name (str): Name to register the project under in the database.

    Returns:
        str: Import status and project statistics.
    """
    from dotenv import load_dotenv

    load_dotenv(DB_ENV_PATH)
    host = os.getenv("DB_HOST", "localhost")
    port = os.getenv("DB_PORT", "5432")
    user = os.getenv("DB_USER", "postgres")
    password = os.getenv("DB_PASSWORD", "")
    database = os.getenv("DB_NAME", "ast_database")

    if DB_DIR not in sys.path:
        sys.path.insert(0, DB_DIR)
    from import_any_project import UniversalProjectImporter

    importer = UniversalProjectImporter(
        host=host, port=port, user=user, password=password, database=database
    )

    # Non-interactive: create or reuse the project
    importer.cursor.execute(
        "SELECT project_id FROM projects WHERE project_name = %s",
        (project_name,)
    )
    result = importer.cursor.fetchone()
    if result:
        project_id = result[0]
    else:
        importer.cursor.execute(
            "INSERT INTO projects (project_name) VALUES (%s) RETURNING project_id",
            (project_name,)
        )
        project_id = importer.cursor.fetchone()[0]
        importer.conn.commit()

    importer.import_ast_json(ast_file, project_id)
    stats = importer.get_project_stats(project_id)
    importer.close()

    return f"Import complete. Project '{project_name}' (ID: {project_id}). Stats: {stats}"


# CREATE AGENT
model = BedrockModel()

agent = CodeAgent(
    tools=[list_dir, run_ast_parser, setup_database, import_ast_to_database],
    model=model,
    additional_authorized_imports=["os", "re", "collections"],
    executor_kwargs={"timeout_seconds": 900},
)


# CONFIGURATION
source_code_path = "Test Codebases/juice-shop-master"  # Change to target codebase
project_name = os.path.basename(source_code_path)
ast_output_file = os.path.join(output_dir, f"ast_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")

task = f"""
You have four tools: list_dir, run_ast_parser, setup_database, import_ast_to_database.

Your goal: parse the codebase at '{source_code_path}' into an AST and store it in the database.

Steps (execute in order):
1. Use list_dir to scan '{source_code_path}' (top level and a few subdirectories) to find what file extensions exist.
2. Map the extensions to language names:
   .php → php | .py → python | .js/.jsx → javascript | .ts/.tsx → typescript
   .java → java | .c/.h → c | .cpp/.cc/.hpp → cpp | .rs → rust | .go → go
   .rb → ruby | .cs → c_sharp | .html/.htm → html | .css → css | .sh → bash
3. Call run_ast_parser with the detected languages, directory='{source_code_path}', output_file='{ast_output_file}'.
4. Call setup_database() to ensure the database exists (safe to call even if it already exists).
5. Call import_ast_to_database(ast_file='{ast_output_file}', project_name='{project_name}').
6. Return a short summary of what was done.
"""

try:
    print(f"--- Agent Started: {datetime.now()} ---")
    result = agent.run(task)
    print(f"\n--- Done ---")

finally:
    sys.stdout = sys.__stdout__
    logger.log_file.close()
