"""
Security Code Tracer v2 - Skill-Based Agent
============================================
Traces DAST findings to source code using a modular skill system.
All analysis logic lives in /skills/ markdown files, not hardcoded in the task.

Usage:
    python agent_tracer_v2.py --csv findings.csv --project myapp --codebase ./src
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
from Tools import tracer_tools, analyzer_tools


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
    # AGENT 2: ANALYZER - Finds vulnerable code in the handler
    # =========================================================================
    # COMMENTED OUT FOR TESTING AGENT 1 ONLY
    # analyzer_agent = CodeAgent(
    #     tools=analyzer_tools,  # Imported from Tools package
    #     model=model,
    #     additional_authorized_imports=["json", "re"],
    #     executor_kwargs={"timeout_seconds": 600},
    # )

    # def get_analyzer_task(tracer_result: dict) -> str:
    #     """Generate analyzer task with tracer results."""
    #     handler_file = tracer_result.get('handler_file', 'Unknown')
    #     return f"""
    # You are a vulnerability analyzer agent. Find the vulnerable code in the handler file.
    #
    # ## STEP 1: LOAD SKILL (DO THIS FIRST)
    #
    # Load the skill that guides your work:
    # 1. analyzer_skill = read_skill('vulnerability-analyzer')
    #
    # Read and follow the instructions in this skill carefully.
    #
    # ## FINDING DETAILS (from DAST report)
    #
    # Vulnerability: {tracer_result.get('finding', {}).get('vulnerability', 'Unknown')}
    # Summary: {tracer_result.get('finding', {}).get('summary', '')}
    # Implication: {tracer_result.get('finding', {}).get('implication', '')}
    # Recommendation: {tracer_result.get('finding', {}).get('recommendation', '')}
    # Endpoint: {tracer_result.get('request', {}).get('endpoint', '')}
    # Method: {tracer_result.get('request', {}).get('method', '')}
    #
    # ## HANDLER FILE
    #
    # Path: {handler_file}
    #
    # ## STEP 2: ANALYZE (follow vulnerability-analyzer skill)
    #
    # Use the approach described in the vulnerability-analyzer skill to:
    # 1. Read the handler file
    # 2. Understand what vulnerability to look for based on the finding details
    # 3. Correlate the finding with actual code
    # 4. Identify the exact vulnerable line
    #
    # ## OUTPUT
    #
    # Call final_answer() with: status, handler_file, line_number (integer), vulnerable_code (actual code from file), user_input, sink, why_vulnerable.
    #
    # All strings must be single line. vulnerable_code MUST exist in the file you read.
    # Use status="partial" if vulnerability not found.
    # """

    # =========================================================================
    # RUN PIPELINE
    # =========================================================================
    try:
        print(f"--- Agent Tracer v2 Started: {datetime.now()} ---")
        print(f"Project: {PROJECT_NAME}")
        print(f"CSV: {CSV_FILE}")
        print(f"Codebase: {CODEBASE_PATH}")
        print("=" * 80)

        # Run Agent 1: Tracer
        print("\n" + "=" * 80)
        print("AGENT 1: TRACER - Finding handler file...")
        print("=" * 80)
        tracer_result = tracer_agent.run(tracer_task)
        print(f"\nTracer Result: {tracer_result}")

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

        # Check if tracer succeeded
        if tracer_result.get("status") == "failed":
            print("\n" + "=" * 80)
            print("TRACER FAILED - Cannot proceed to analyzer")
            print("=" * 80)
            print(tracer_result)
        else:
            # AGENT 2 COMMENTED OUT FOR TESTING
            print("\n" + "=" * 80)
            print("TRACER COMPLETED")
            print("=" * 80)
            print(json.dumps(tracer_result, indent=2))
            # # Run Agent 2: Analyzer
            # print("\n" + "=" * 80)
            # print("AGENT 2: ANALYZER - Finding vulnerable code...")
            # print("=" * 80)
            # analyzer_task = get_analyzer_task(tracer_result)
            # analyzer_result = analyzer_agent.run(analyzer_task)
            # print(f"\nAnalyzer Result: {analyzer_result}")

            # # Combine results for final output
            # print("\n" + "=" * 80)
            # print("FINAL COMBINED RESULT")
            # print("=" * 80)

            # if isinstance(analyzer_result, str):
            #     try:
            #         analyzer_result = ast.literal_eval(analyzer_result)
            #     except:
            #         try:
            #             analyzer_result = json.loads(analyzer_result)
            #         except:
            #             analyzer_result = {"status": "partial", "notes": "Could not parse analyzer result"}

            # final_result = {
            #     "status": analyzer_result.get("status", "partial"),
            #     "finding": tracer_result.get("finding", {}),
            #     "request": tracer_result.get("request", {}),
            #     "trace": {
            #         "routing_file": tracer_result.get("routing_file", ""),
            #         "handler_file": tracer_result.get("handler_file", ""),
            #     },
            #     "vulnerability_location": {
            #         "file": analyzer_result.get("handler_file", ""),
            #         "line_number": analyzer_result.get("line_number", 0),
            #         "vulnerable_code": analyzer_result.get("vulnerable_code", ""),
            #         "user_input": analyzer_result.get("user_input", ""),
            #         "sink": analyzer_result.get("sink", ""),
            #         "why_vulnerable": analyzer_result.get("why_vulnerable", ""),
            #     }
            # }
            # print(json.dumps(final_result, indent=2))

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


if __name__ == "__main__":
    main()
