"""
AST Parser Agent - LangChain Version
=====================================
Parses source code into an Abstract Syntax Tree (AST), analyzes routing patterns,
and stores results in a PostgreSQL database.

Usage:
    python agent_parser_langchain.py
    python agent_parser_langchain.py --codebase "Test Codebases/juice-shop-master" --project "juice-shop"
"""

import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Type

import boto3
from botocore.config import Config
from langchain_aws import ChatBedrock
from langchain_core.messages import ToolMessage
from langchain_core.tools import BaseTool
from pydantic import BaseModel, Field


# === CONFIGURATION ===
BASE_DIR = Path(__file__).resolve().parent.parent  # Go up one level from agents/
PARSER_SCRIPT = BASE_DIR / "tools" / "multi_language_ast_parser.py"
DB_DIR = BASE_DIR / "database"
DB_ENV_PATH = DB_DIR / ".env"

# Import centralized config
from agents.config import (
    AWS_PROFILE as PROFILE_NAME,
    AWS_REGION as REGION,
    BEDROCK_MODEL_ID as MODEL_ID,
    BEDROCK_READ_TIMEOUT,
    BEDROCK_CONNECT_TIMEOUT,
)


# === OUTPUT LOGGING ===
os.environ["FORCE_COLOR"] = "1"
OUTPUT_DIR = BASE_DIR / "filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = OUTPUT_DIR / f"langchain_parser_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


class OutputLogger:
    """Tee stdout to terminal and log file, stripping ANSI codes from file."""

    def __init__(self, filename: Path):
        self.terminal = sys.stdout
        self.log_file = open(filename, "w", encoding="utf-8")
        self.ansi_escape = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

    def write(self, message: str):
        try:
            self.terminal.write(message)
        except UnicodeEncodeError:
            safe_message = message.encode(self.terminal.encoding or 'cp1252', errors='replace').decode(self.terminal.encoding or 'cp1252')
            self.terminal.write(safe_message)
        self.log_file.write(self.ansi_escape.sub("", message))

    def flush(self):
        self.terminal.flush()
        self.log_file.flush()


# =============================================================================
# LANGCHAIN TOOL DEFINITIONS
# =============================================================================

class ListDirInput(BaseModel):
    path: str = Field(description="Directory path to inspect")


class ListDirTool(BaseTool):
    name: str = "list_dir"
    description: str = "List files and folders in a directory. Returns names of files and subdirectories."
    args_schema: Type[BaseModel] = ListDirInput

    def _run(self, path: str) -> str:
        if not os.path.isdir(path):
            return json.dumps({"error": f"Not a directory: {path}", "items": []})
        try:
            items = os.listdir(path)
            return json.dumps({"path": path, "items": items, "count": len(items)})
        except OSError as e:
            return json.dumps({"error": str(e), "items": []})


class ReadTextFileInput(BaseModel):
    path: str = Field(description="File path to read")
    start_line: int = Field(default=1, description="1-based line number to begin at")
    num_lines: int = Field(default=200, description="Maximum number of lines to return")


class ReadTextFileTool(BaseTool):
    name: str = "read_text_file"
    description: str = "Read a slice of a text file. Returns the requested file segment with line numbers."
    args_schema: Type[BaseModel] = ReadTextFileInput

    def _run(self, path: str, start_line: int = 1, num_lines: int = 200) -> str:
        if not os.path.isfile(path):
            return json.dumps({"error": f"Not a file: {path}", "content": ""})
        if num_lines <= 0:
            return json.dumps({"error": "num_lines must be positive", "content": ""})

        safe_start = max(1, start_line)
        max_lines = min(1000, num_lines)
        collected = []

        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                for idx, line in enumerate(handle, start=1):
                    if idx < safe_start:
                        continue
                    collected.append(line.rstrip("\n"))
                    if len(collected) >= max_lines:
                        break
        except OSError as e:
            return json.dumps({"error": str(e), "content": ""})

        return json.dumps({
            "path": path,
            "start_line": safe_start,
            "lines_read": len(collected),
            "content": "\n".join(collected)
        })


class RunAstParserInput(BaseModel):
    languages: list = Field(description="List of language names to parse (e.g., ['javascript', 'typescript', 'html', 'json', 'yaml'])")
    directory: str = Field(description="Path to the codebase directory to parse")
    output_file: str = Field(description="Path for the output AST JSON file")


class RunAstParserTool(BaseTool):
    name: str = "run_ast_parser"
    description: str = """Run multi_language_ast_parser.py to generate an AST JSON for the given codebase.
Supported languages: php, python, javascript, typescript, java, c, cpp, rust, go, ruby, c_sharp, swift, kotlin, scala, perl, bash, sql, html, css, json, yaml, xml, r, lua, haskell, ocaml, elixir, dart"""
    args_schema: Type[BaseModel] = RunAstParserInput

    def _run(self, languages: list, directory: str, output_file: str) -> str:
        python_exe = sys.executable
        cmd = [python_exe, "-X", "utf8", str(PARSER_SCRIPT), "--languages"] + languages + [
            "--directory", directory,
            "--output", output_file,
        ]

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=600
            )
            output = (proc.stdout + proc.stderr).strip()
            return json.dumps({
                "success": proc.returncode == 0,
                "return_code": proc.returncode,
                "output": output,
                "output_file": output_file
            })
        except subprocess.TimeoutExpired:
            return json.dumps({"error": "Parser timed out after 600 seconds"})
        except Exception as e:
            return json.dumps({"error": str(e)})


class SetupdatabaseInput(BaseModel):
    pass


class SetupdatabaseTool(BaseTool):
    name: str = "setup_database"
    description: str = "Ensure the PostgreSQL database and schema exist. Safe to call even if database already exists. Reads DB credentials from database/.env."
    args_schema: Type[BaseModel] = SetupdatabaseInput

    def _run(self) -> str:
        try:
            import psycopg2
            from psycopg2 import sql as pgsql
            from dotenv import load_dotenv

            load_dotenv(DB_ENV_PATH)
            host = os.getenv("DB_HOST", "localhost")
            port = int(os.getenv("DB_PORT", "5432"))
            user = os.getenv("DB_USER", "postgres")
            password = os.getenv("DB_PASSWORD", "")
            db_name = os.getenv("DB_NAME", "ast_database")

            conn = psycopg2.connect(host=host, port=port, user=user, password=password, database="postgres")
            conn.autocommit = True
            cur = conn.cursor()
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,))
            exists = cur.fetchone() is not None
            cur.close()
            conn.close()

            if exists:
                return json.dumps({
                    "success": True,
                    "message": f"database '{db_name}' already exists. Skipping creation.",
                    "database": db_name
                })

            conn = psycopg2.connect(host=host, port=port, user=user, password=password, database="postgres")
            conn.autocommit = True
            cur = conn.cursor()
            cur.execute(pgsql.SQL("CREATE DATABASE {}").format(pgsql.Identifier(db_name)))
            cur.close()
            conn.close()

            if str(DB_DIR) not in sys.path:
                sys.path.insert(0, str(DB_DIR))
            from setup_postgres import create_schema
            create_schema(host, port, user, password, db_name)

            return json.dumps({
                "success": True,
                "message": f"database '{db_name}' created and schema initialized successfully.",
                "database": db_name
            })
        except Exception as e:
            return json.dumps({"success": False, "error": str(e)})


class ImportAstTodatabaseInput(BaseModel):
    ast_file: str = Field(description="Path to the AST JSON file to import")
    project_name: str = Field(description="Name to register the project under in the database")
    routing_style: str = Field(default="", description="Dominant routing style (optional)")
    routing_files: list = Field(default=[], description="Routing declaration file paths (optional)")
    reason: str = Field(default="", description="Short routing analysis reason (optional)")
    evidence: list = Field(default=[], description="Routing evidence snippets as list of {path, snippet} objects (optional)")


class ImportAstTodatabaseTool(BaseTool):
    name: str = "import_ast_to_database"
    description: str = """Import an AST JSON file into the PostgreSQL database.
If force=False (default) and project already exists, skips import and returns existing stats.
If force=True, deletes existing project data before importing fresh.
If routing metadata is provided, stores it in project_metadata in the same flow.
Reads DB credentials from database/.env."""
    args_schema: Type[BaseModel] = ImportAstTodatabaseInput
    force_override: bool = False

    def _run(
        self,
        ast_file: str,
        project_name: str,
        routing_style: str = "",
        routing_files: list = None,
        reason: str = "",
        evidence: list = None
    ) -> str:
        try:
            from dotenv import load_dotenv
            from psycopg2.extras import Json

            actual_force = self.force_override

            load_dotenv(DB_ENV_PATH)
            host = os.getenv("DB_HOST", "localhost")
            port = os.getenv("DB_PORT", "5432")
            user = os.getenv("DB_USER", "postgres")
            password = os.getenv("DB_PASSWORD", "")
            database = os.getenv("DB_NAME", "ast_database")

            if str(DB_DIR) not in sys.path:
                sys.path.insert(0, str(DB_DIR))
            from import_any_project import UniversalProjectImporter

            importer = UniversalProjectImporter(
                host=host, port=port, user=user, password=password, database=database
            )

            importer.cursor.execute(
                "SELECT project_id FROM projects WHERE project_name = %s",
                (project_name,)
            )
            result = importer.cursor.fetchone()

            if result:
                project_id = result[0]
                if not actual_force:
                    stats = importer.get_project_stats(project_id)
                    importer.close()
                    return json.dumps({
                        "success": True,
                        "skipped": True,
                        "project_name": project_name,
                        "project_id": project_id,
                        "message": f"Project '{project_name}' already exists. Use force=True to replace.",
                        "stats": stats,
                        "metadata_status": "skipped (project exists)"
                    })

                importer.cursor.execute(
                    "DELETE FROM project_metadata WHERE project_id = %s",
                    (project_id,)
                )
                importer.cursor.execute(
                    "DELETE FROM files WHERE project_id = %s",
                    (project_id,)
                )
                importer.conn.commit()
            else:
                importer.cursor.execute(
                    "INSERT INTO projects (project_name) VALUES (%s) RETURNING project_id",
                    (project_name,)
                )
                project_id = importer.cursor.fetchone()[0]
                importer.conn.commit()

            importer.import_ast_json(ast_file, project_id)

            metadata_status = "metadata skipped"
            has_metadata = bool(routing_style or routing_files or reason or evidence)
            if has_metadata:
                safe_files = routing_files if isinstance(routing_files, list) else []
                safe_evidence = evidence if isinstance(evidence, list) else []

                importer.cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS project_metadata (
                        metadata_id SERIAL PRIMARY KEY,
                        project_id INTEGER UNIQUE REFERENCES projects(project_id) ON DELETE CASCADE,
                        routing_style VARCHAR(64),
                        routing_files JSONB DEFAULT '[]'::jsonb,
                        routing_reason TEXT,
                        routing_evidence JSONB DEFAULT '[]'::jsonb,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                    """
                )

                importer.cursor.execute(
                    """
                    INSERT INTO project_metadata (project_id, routing_style, routing_files, routing_reason, routing_evidence)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (project_id)
                    DO UPDATE SET
                        routing_style = EXCLUDED.routing_style,
                        routing_files = EXCLUDED.routing_files,
                        routing_reason = EXCLUDED.routing_reason,
                        routing_evidence = EXCLUDED.routing_evidence,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (project_id, routing_style, Json(safe_files), reason, Json(safe_evidence)),
                )
                importer.conn.commit()
                metadata_status = f"metadata stored (routing_style={routing_style or 'Unknown'})"

            stats = importer.get_project_stats(project_id)
            importer.close()

            return json.dumps({
                "success": True,
                "project_name": project_name,
                "project_id": project_id,
                "stats": stats,
                "metadata_status": metadata_status
            })
        except Exception as e:
            return json.dumps({"success": False, "error": str(e)})


# =============================================================================
# AGENT IMPLEMENTATION
# =============================================================================

SYSTEM_PROMPT = """You are an AST parsing and routing analysis agent. Your task is to:
1. Parse source code into an Abstract Syntax Tree (AST)
2. Analyze the routing declaration style used by the project
3. Store the results in a PostgreSQL database

## Your Tools

- list_dir: Browse directory contents to explore the codebase structure
- read_text_file: Read file slices to inspect routing-related code
- run_ast_parser: Execute the multi-language AST parser with specified languages
- setup_database: Create/verify PostgreSQL database and schema
- import_ast_to_database: Import AST JSON and routing metadata (skips if project exists unless force=True)

## Language Detection

When scanning the codebase, identify ALL file types present and include them for parsing:
- Source code: .ts, .tsx, .js, .jsx, .py, .php, .java, .go, .rb, .rs, .cs, .cpp, .c, etc.
- Markup/templates: .html, .htm
- Stylesheets: .css
- Configuration/data files: .json, .yaml, .yml, .xml
- Scripts: .sh, .bash, .sql

Be comprehensive - include configuration files (json, yaml) as they often contain important application structure.
Map extensions to parser language names:
.js/.jsx → javascript | .ts/.tsx → typescript | .py → python | .php → php
.json → json | .yaml/.yml → yaml | .html/.htm → html | .css → css
.java → java | .go → go | .rb → ruby | .rs → rust | .cs → c_sharp
.c/.h → c | .cpp/.cc/.hpp → cpp | .sh/.bash → bash | .sql → sql | .xml → xml

## Routing Styles

Determine which style best describes the project:
- **Declarative**: Routes defined using decorators or annotations (e.g., @app.route, @GetMapping)
- **Imperative**: Routes defined programmatically by calling router methods (e.g., router.get(), app.use())
- **Convention-based**: Routes derived from file/folder structure (e.g., Next.js pages/, Nuxt)
- **Configuration-based**: Routes defined in config files (e.g., routes.yaml, web.xml)

## Important Notes

- Only inspect routing-heavy paths (router configs, pages folder, navigation logic)
- Capture 1-2 short code snippets (≤6 lines each) as evidence
- Always call import_ast_to_database with routing metadata in the same call (not as a later step)
- The evidence parameter should be a list of objects like [{"path": "...", "snippet": "..."}]"""


def run_agent(llm, tools, task: str, max_iterations: int = 20) -> dict:
    """Run the agent loop with tool calling."""

    tools_dict = {tool.name: tool for tool in tools}
    llm_with_tools = llm.bind_tools(tools)

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": task}
    ]

    final_result = None
    total_input_tokens = 0
    total_output_tokens = 0

    for iteration in range(max_iterations):
        print(f"\n--- Iteration {iteration + 1} ---")

        response = llm_with_tools.invoke(messages)

        # Track token usage (check both new and old LangChain formats)
        if hasattr(response, 'usage_metadata') and response.usage_metadata:
            total_input_tokens += response.usage_metadata.get('input_tokens', 0)
            total_output_tokens += response.usage_metadata.get('output_tokens', 0)
        elif hasattr(response, 'response_metadata') and response.response_metadata:
            usage = response.response_metadata.get('usage', {})
            total_input_tokens += usage.get('input_tokens', 0)
            total_output_tokens += usage.get('output_tokens', 0)
        content_preview = response.content[:500] if response.content else '[No text content]'
        print(f"Assistant: {content_preview}...")

        if not response.tool_calls:
            print("\n[Agent finished - no more tool calls]")
            print(f"[Token Usage] Input: {total_input_tokens}, Output: {total_output_tokens}")
            return {
                "status": "complete",
                "final_message": response.content,
                "result": final_result,
                "token_usage": {
                    "input_tokens": total_input_tokens,
                    "output_tokens": total_output_tokens,
                }
            }

        messages.append(response)

        for tool_call in response.tool_calls:
            tool_name = tool_call["name"]
            tool_args = tool_call["args"]
            tool_id = tool_call["id"]

            print(f"\n[Tool Call] {tool_name}")
            print(f"  Args: {json.dumps(tool_args, indent=2)[:500]}...")

            if tool_name in tools_dict:
                try:
                    result = tools_dict[tool_name]._run(**tool_args)
                    print(f"  Result: {result[:800]}...")

                    if tool_name == "import_ast_to_database":
                        try:
                            final_result = json.loads(result)
                        except json.JSONDecodeError:
                            pass
                except Exception as e:
                    result = json.dumps({"error": str(e)})
                    print(f"  Error: {e}")
            else:
                result = json.dumps({"error": f"Unknown tool: {tool_name}"})

            messages.append(ToolMessage(content=result, tool_call_id=tool_id))

    print(f"\n[Agent reached max iterations ({max_iterations})]")
    print(f"[Token Usage] Input: {total_input_tokens}, Output: {total_output_tokens}")
    return {
        "status": "partial",
        "notes": f"Reached max iterations ({max_iterations})",
        "result": final_result,
        "token_usage": {
            "input_tokens": total_input_tokens,
            "output_tokens": total_output_tokens,
        }
    }


# =============================================================================
# MAIN
# =============================================================================

def parse_args():
    """Parse command line arguments."""
    import argparse

    parser = argparse.ArgumentParser(
        description="AST Parser Agent - LangChain Version",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent_parser_langchain.py --codebase "Test Codebases/juice-shop-master" --project "juice-shop"
  python agent_parser_langchain.py -b ./my-app -p my-app
        """,
    )
    parser.add_argument(
        "-b", "--codebase",
        required=True,
        help="Path to the source codebase to parse",
    )
    parser.add_argument(
        "-p", "--project",
        required=True,
        help="Name to register the project under in the database",
    )
    parser.add_argument(
        "-f", "--force",
        action="store_true",
        help="Replace existing project data if project already exists in database",
    )
    return parser.parse_args()


def run(codebase: Path, project: str, force: bool = False) -> dict:
    """
    Core parser logic. Can be called programmatically by orchestrator.

    Args:
        codebase: Path to the source codebase to parse
        project: Project name to register in the database
        force: If True, replace existing project data

    Returns:
        dict with parsing results and status
    """
    source_code_path = str(codebase.resolve())
    project_name = project
    ast_output_file = str(OUTPUT_DIR / f"ast_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")

    logger = OutputLogger(LOG_FILE)
    sys.stdout = logger

    try:
        print(f"--- LangChain AST Parser Agent Started: {datetime.now()} ---")
        print(f"Source Code Path: {source_code_path}")
        print(f"Project Name: {project_name}")
        print(f"AST Output File: {ast_output_file}")
        print("=" * 80)

        session = boto3.Session(profile_name=PROFILE_NAME)
        bedrock_client = session.client(
            "bedrock-runtime",
            region_name=REGION,
            config=Config(read_timeout=600, connect_timeout=60),
        )

        llm = ChatBedrock(
            client=bedrock_client,
            model_id=MODEL_ID,
            model_kwargs={
                "temperature": 0,
                "max_tokens": 5000,
            },
        )

        import_tool = ImportAstTodatabaseTool()
        import_tool.force_override = force

        tools = [
            ListDirTool(),
            ReadTextFileTool(),
            RunAstParserTool(),
            SetupdatabaseTool(),
            import_tool,
        ]

        task = f"""
You have five tools: list_dir, read_text_file, run_ast_parser, setup_database, import_ast_to_database.

Goals:
1. Parse the codebase at '{source_code_path}' into an AST and store it in the database.
2. Analyze the routing declaration style used by the project.

Steps:
1. **Explore the codebase structure**: Use list_dir to scan '{source_code_path}' and key subdirectories.
   Identify ALL file extensions present in the project - source files, templates, stylesheets, and configuration files.

2. **Analyze routing style**:
   - Inspect routing-heavy paths (router configs, routes folder, pages folder, navigation logic)
   - Use read_text_file to examine relevant files
   - Determine the dominant style: Declarative, Imperative, Convention-based, or Configuration-based
   - Capture 1-2 short code snippets (≤6 lines) as evidence

3. **Parse the codebase**: Call run_ast_parser with:
   - ALL languages detected in the codebase (be comprehensive - include json, yaml, html, css alongside source code)
   - directory='{source_code_path}'
   - output_file='{ast_output_file}'

4. **Setup database**: Call setup_database() to ensure the database exists.

5. **Import to database**: Call import_ast_to_database with all metadata in a single call:
   - ast_file='{ast_output_file}'
   - project_name='{project_name}'
   - routing_style, routing_files, reason, evidence

6. **Report results**:
    Style: <dominant style>
    Routing Files: <comma-separated list or "Unknown">
    Evidence:
    - <path>: <snippet>
    Reason: <1-2 line explanation>
    Metadata Stored: <status from import>
"""

        print("\n" + "=" * 80)
        print("LANGCHAIN PARSER: Starting AST parsing and routing analysis...")
        print("=" * 80)

        try:
            result = run_agent(llm, tools, task, max_iterations=20)
            print(f"\n--- Agent Result ---")
            print(json.dumps(result, indent=2, default=str))

        except Exception as e:
            print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()
            result = {
                "status": "error",
                "error": str(e),
                "token_usage": {"input_tokens": 0, "output_tokens": 0},
            }

        print("\n" + "=" * 80)
        print("FINAL RESULT")
        print("=" * 80)
        print(json.dumps(result, indent=2, default=str))

        print(f"\n--- Done: {datetime.now()} ---")

        return result

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


def main():
    """CLI entry point - parses args and calls run()"""
    args = parse_args()

    result = run(
        codebase=Path(args.codebase),
        project=args.project,
        force=args.force,
    )

    return result


if __name__ == "__main__":
    main()
