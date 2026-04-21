"""
Security Code Tracer - Agent 1
==============================
Traces DAST findings to source code handler files.
Uses a modular skill system with logic in /skills/ markdown files.

Usage:
    python agent_tracer_v2.py --csv findings.csv --project myapp --codebase ./src

Output can be piped to agent_vuln_analyzer.py for vulnerability analysis.
"""

import ast
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

import boto3
from botocore.config import Config
from smolagents import CodeAgent
from smolagents.models import ChatMessage, Model

# Import modular tools
from Tools import configure as configure_tools
from Tools import tracer_tools


# === CONFIGURATION ===
BASE_DIR = Path(__file__).resolve().parent
DB_DIR = BASE_DIR / "Database"
QUERY_SCRIPT = DB_DIR / "query_ast_database.py"
SKILLS_DIR = BASE_DIR / "skills"

PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"

# Runtime configuration (set via CLI args)
CSV_FILE: Path = None
PROJECT_NAME: str = None
CODEBASE_PATH: Path = None


# === OUTPUT LOGGING ===
os.environ["FORCE_COLOR"] = "1"
OUTPUT_DIR = BASE_DIR / "Filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = OUTPUT_DIR / f"agent_tracer_v2_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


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


logger = OutputLogger(LOG_FILE)
sys.stdout = logger


# === BEDROCK MODEL ===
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

        for message in messages:
            if message.role == "system":
                system_prompt = message.content
                continue
            if message.role not in ("user", "assistant"):
                continue
            bedrock_messages.append({"role": message.role, "content": message.content})

        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 8000,
            "temperature": 0,
            "messages": bedrock_messages,
        }
        if system_prompt:
            body["system"] = system_prompt

        import time
        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = self.client.invoke_model(
                    modelId=MODEL_ID,
                    body=json.dumps(body),
                    contentType="application/json",
                    accept="application/json",
                )
                result = json.loads(response["body"].read())
                content = result.get("content", [])
                if not content:
                    print(f"[BEDROCK WARNING] Empty response (attempt {attempt + 1}/{max_retries})")
                    if attempt < max_retries - 1:
                        time.sleep(2)
                        continue
                    raise RuntimeError("Bedrock returned empty content after retries")
                return ChatMessage(role="assistant", content=content[0]["text"])
            except Exception as e:
                print(f"[BEDROCK ERROR] Attempt {attempt + 1}: {type(e).__name__}: {e}")
                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue
                raise


# =============================================================================
# TOOLS - Imported from Tools package
# =============================================================================
# All tools are now in the Tools/ directory for modularity.
# See Tools/__init__.py for available tools.


# =============================================================================
# MAIN
# =============================================================================
def parse_args():
    """Parse command line arguments."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Security Code Tracer v2 - Skill-Based Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent_tracer_v2.py --csv findings.csv --project myapp --codebase ./src
  python agent_tracer_v2.py -c ./reports/scan.csv -p webapp-v2 -b /path/to/code
        """,
    )
    parser.add_argument(
        "--csv", "-c",
        required=True,
        help="Path to CSV file containing DAST findings",
    )
    parser.add_argument(
        "--project", "-p",
        required=True,
        help="Project name (must match a project in the AST database)",
    )
    parser.add_argument(
        "--codebase", "-b",
        required=True,
        help="Path to the project codebase directory",
    )
    return parser.parse_args()


def main():
    global CSV_FILE, PROJECT_NAME, CODEBASE_PATH

    args = parse_args()

    CSV_FILE = Path(args.csv).resolve()
    PROJECT_NAME = args.project
    CODEBASE_PATH = Path(args.codebase).resolve()

    if not CSV_FILE.exists():
        print(f"Error: CSV file not found: {CSV_FILE}")
        sys.exit(1)

    if not CODEBASE_PATH.exists():
        print(f"Error: Codebase path not found: {CODEBASE_PATH}")
        sys.exit(1)

    if not SKILLS_DIR.exists():
        print(f"Error: Skills directory not found: {SKILLS_DIR}")
        sys.exit(1)

    # Configure the tools with runtime paths
    configure_tools(
        skills_dir=SKILLS_DIR,
        csv_file=CSV_FILE,
        codebase_path=CODEBASE_PATH,
        db_dir=DB_DIR,
        query_script=QUERY_SCRIPT,
    )

    model = BedrockModel()

    # =========================================================================
    # AGENT 1: TRACER - Finds the handler file from DAST finding
    # =========================================================================
    tracer_agent = CodeAgent(
        tools=tracer_tools,  # Imported from Tools package
        model=model,
        additional_authorized_imports=["json", "re"],
        executor_kwargs={"timeout_seconds": 600},
    )

    tracer_task = f"""
You are a routing tracer agent. Trace the DAST finding's endpoint to its handler file.

PROJECT_NAME = '{PROJECT_NAME}'

Load and follow the tracer-workflow skill:
```python
skill = read_skill('tracer-workflow')
print(skill)
```

Then execute the workflow steps described in the skill, using the available tools.

## Quick Reference (from skill)

Step 1 - Extract finding:
```python
finding = extract_dast_finding_details(0)
print("Endpoint:", finding['endpoint'])
print("Method:", finding['method'])
print("Vulnerability:", finding['vulnerability'])
```

Step 2 - Search for route:
```python
route_result = search_route_in_project(PROJECT_NAME, finding['endpoint'], finding['method'])
print("Found:", route_result['found'])
if route_result['found']:
    print("File:", route_result['routing_file'])
    print("Handler:", route_result['handler_name'])
```

Step 3 - Locate handler file:
```python
handler_result = locate_handler_file(
    route_result.get('handler_name'),
    PROJECT_NAME,
    route_result.get('file_content')
)
print("Handler file:", handler_result.get('handler_file'))
```

Step 4 - Output:
```python
final_answer({{
    "status": "success" if handler_result.get('found') else ("partial" if route_result['found'] else "failed"),
    "finding": {{
        "vulnerability": finding['vulnerability'],
        "severity": finding['severity'],
        "summary": finding['summary'],
        "implication": finding['implication'],
        "recommendation": finding['recommendation']
    }},
    "request": {{
        "method": finding['method'],
        "endpoint": finding['endpoint'],
        "host": finding['host']
    }},
    "routing_file": route_result.get('routing_file', 'Not found'),
    "route_definition": [m['content'] for m in route_result.get('route_matches', [])],
    "handler_name": route_result.get('handler_name', 'Not extracted'),
    "handler_file": handler_result.get('handler_file', 'Not found')
}})
```
"""

    # =========================================================================
    # RUN TRACER
    # =========================================================================
    try:
        print(f"--- Agent Tracer v2 Started: {datetime.now()} ---")
        print(f"Project: {PROJECT_NAME}")
        print(f"CSV: {CSV_FILE}")
        print(f"Codebase: {CODEBASE_PATH}")
        print("=" * 80)

        # Run Agent 1: Tracer with retry on failure
        print("\n" + "=" * 80)
        print("AGENT 1: TRACER - Finding handler file...")
        print("=" * 80)

        max_agent_retries = 2
        tracer_result = None

        for attempt in range(max_agent_retries):
            try:
                tracer_result = tracer_agent.run(tracer_task)
                print(f"\nTracer Result: {tracer_result}")
                break  # Success, exit retry loop
            except RuntimeError as e:
                if "empty content" in str(e).lower() and attempt < max_agent_retries - 1:
                    print(f"\n[AGENT RECOVERY] Empty response error, retrying ({attempt + 1}/{max_agent_retries})...")
                    continue
                else:
                    print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
                    tracer_result = {
                        "status": "failed",
                        "error": str(e),
                        "finding": {},
                        "request": {},
                        "routing_file": "Not found",
                        "route_definition": [],
                        "handler_name": "Not extracted",
                        "handler_file": "Not found"
                    }
                    break
            except Exception as e:
                print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
                tracer_result = {
                    "status": "failed",
                    "error": str(e),
                    "finding": {},
                    "request": {},
                    "routing_file": "Not found",
                    "route_definition": [],
                    "handler_name": "Not extracted",
                    "handler_file": "Not found"
                }
                break

        # Parse tracer result
        if isinstance(tracer_result, str):
            import ast
            try:
                tracer_result = ast.literal_eval(tracer_result)
            except:
                try:
                    tracer_result = json.loads(tracer_result)
                except:
                    tracer_result = {"status": "failed", "reason": "Could not parse tracer result"}

        # Output result
        print("\n" + "=" * 80)
        if tracer_result.get("status") == "failed":
            print("TRACER FAILED")
        else:
            print("TRACER COMPLETED")
        print("=" * 80)
        print(json.dumps(tracer_result, indent=2))

        # Save result to file for use with analyzer
        output_file = OUTPUT_DIR / f"tracer_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        output_file.write_text(json.dumps(tracer_result, indent=2), encoding="utf-8")
        print(f"\nResult saved to: {output_file}")
        print(f"\nTo analyze, run:")
        print(f"  python agent_vuln_analyzer.py -t {output_file} -p {PROJECT_NAME} -b {CODEBASE_PATH}")

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


if __name__ == "__main__":
    main()
