"""
Security Vulnerability Analyzer - Agent 2
==========================================
Analyzes handler files to find vulnerable code based on DAST findings.
Takes tracer output as input and locates the exact vulnerable code.

Usage:
    python agent_vuln_analyzer.py --tracer-result result.json --project myapp --codebase ./src
    python agent_vuln_analyzer.py --tracer-result - --project myapp --codebase ./src  # Read from stdin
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
from Tools import analyzer_tools


# === CONFIGURATION ===
BASE_DIR = Path(__file__).resolve().parent
DB_DIR = BASE_DIR / "Database"
QUERY_SCRIPT = DB_DIR / "query_ast_database.py"
SKILLS_DIR = BASE_DIR / "skills"

PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"

# Runtime configuration (set via CLI args)
PROJECT_NAME: str = None
CODEBASE_PATH: Path = None


# === OUTPUT LOGGING ===
os.environ["FORCE_COLOR"] = "1"
OUTPUT_DIR = BASE_DIR / "Filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = OUTPUT_DIR / f"agent_analyzer_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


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
# ANALYZER TASK GENERATOR
# =============================================================================
def get_analyzer_task(tracer_result: dict) -> str:
    """Generate analyzer task with tracer results."""
    handler_file = tracer_result.get('handler_file', 'Unknown')
    return f"""
You are a vulnerability analyzer agent. Find the vulnerable code in the handler file.

## STEP 1: LOAD SKILL (DO THIS FIRST)

Load the skill that guides your work:
```python
analyzer_skill = read_skill('vulnerability-analyzer')
print(analyzer_skill)
```

Read and follow the instructions in this skill carefully.

## FINDING DETAILS (from DAST report)

Vulnerability: {tracer_result.get('finding', {}).get('vulnerability', 'Unknown')}
Summary: {tracer_result.get('finding', {}).get('summary', '')}
Implication: {tracer_result.get('finding', {}).get('implication', '')}
Recommendation: {tracer_result.get('finding', {}).get('recommendation', '')}
Endpoint: {tracer_result.get('request', {}).get('endpoint', '')}
Method: {tracer_result.get('request', {}).get('method', '')}

## HANDLER FILE

Path: {handler_file}
Routing File: {tracer_result.get('routing_file', 'Unknown')}
Handler Name: {tracer_result.get('handler_name', 'Unknown')}
Route Definition: {tracer_result.get('route_definition', [])}

## STEP 2: ANALYZE (follow vulnerability-analyzer skill)

Use the approach described in the vulnerability-analyzer skill to:
1. Read the handler file
2. Understand what vulnerability to look for based on the finding details
3. Correlate the finding with actual code
4. Identify the exact vulnerable line

## STEP 3: SUBMIT RESULT

Use submit_vulnerability() to create verified results - it automatically extracts the correct code:

```python
result = submit_vulnerability(
    file_content=file_data,
    handler_file="{handler_file}",
    line_number=YOUR_LINE_NUMBER,
    function_name="functionName",  # Name of the vulnerable function/class/method
    user_input="how user input enters",
    sink="the dangerous function",
    why_vulnerable="explanation"
)
print(result)  # Check for errors
final_answer(result)
```

The tool extracts vulnerable_code automatically from the file - you cannot override it.
If line_number is wrong, the result will have status="partial" with an error.
"""


# =============================================================================
# MAIN
# =============================================================================
def parse_args():
    """Parse command line arguments."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Security Vulnerability Analyzer - Agent 2",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent_vuln_analyzer.py --tracer-result result.json --project myapp --codebase ./src
  python agent_vuln_analyzer.py --tracer-result - --project myapp --codebase ./src  # stdin
        """,
    )
    parser.add_argument(
        "--tracer-result", "-t",
        required=True,
        help="Path to JSON file with tracer result, or '-' to read from stdin",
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


def load_tracer_result(source: str) -> dict:
    """Load tracer result from file or stdin."""
    if source == "-":
        # Read from stdin
        content = sys.stdin.read()
    else:
        path = Path(source)
        if not path.exists():
            print(f"Error: Tracer result file not found: {path}")
            sys.exit(1)
        content = path.read_text(encoding="utf-8")

    try:
        return json.loads(content)
    except json.JSONDecodeError:
        try:
            return ast.literal_eval(content)
        except:
            print(f"Error: Could not parse tracer result as JSON")
            sys.exit(1)


def main():
    global PROJECT_NAME, CODEBASE_PATH

    args = parse_args()

    PROJECT_NAME = args.project
    CODEBASE_PATH = Path(args.codebase).resolve()

    if not CODEBASE_PATH.exists():
        print(f"Error: Codebase path not found: {CODEBASE_PATH}")
        sys.exit(1)

    if not SKILLS_DIR.exists():
        print(f"Error: Skills directory not found: {SKILLS_DIR}")
        sys.exit(1)

    # Load tracer result
    tracer_result = load_tracer_result(args.tracer_result)

    # Validate tracer result
    if tracer_result.get("status") == "failed":
        print("Error: Tracer result indicates failure, cannot analyze")
        print(json.dumps(tracer_result, indent=2))
        sys.exit(1)

    handler_file = tracer_result.get("handler_file")
    if not handler_file or handler_file == "Not found":
        print("Error: No handler file in tracer result, cannot analyze")
        print(json.dumps(tracer_result, indent=2))
        sys.exit(1)

    # Configure the tools with runtime paths
    configure_tools(
        skills_dir=SKILLS_DIR,
        csv_file=None,  # Not needed for analyzer
        codebase_path=CODEBASE_PATH,
        db_dir=DB_DIR,
        query_script=QUERY_SCRIPT,
    )

    model = BedrockModel()

    # =========================================================================
    # AGENT 2: ANALYZER - Finds vulnerable code in the handler
    # =========================================================================
    analyzer_agent = CodeAgent(
        tools=analyzer_tools,
        model=model,
        additional_authorized_imports=["json", "re"],
        executor_kwargs={"timeout_seconds": 600},
    )

    # =========================================================================
    # RUN ANALYZER
    # =========================================================================
    try:
        print(f"--- Vulnerability Analyzer Started: {datetime.now()} ---")
        print(f"Project: {PROJECT_NAME}")
        print(f"Codebase: {CODEBASE_PATH}")
        print(f"Handler File: {handler_file}")
        print(f"Vulnerability: {tracer_result.get('finding', {}).get('vulnerability', 'Unknown')}")
        print("=" * 80)

        # Run Analyzer with retry on failure
        print("\n" + "=" * 80)
        print("AGENT 2: ANALYZER - Finding vulnerable code...")
        print("=" * 80)

        analyzer_task = get_analyzer_task(tracer_result)
        max_agent_retries = 2
        analyzer_result = None

        for attempt in range(max_agent_retries):
            try:
                analyzer_result = analyzer_agent.run(analyzer_task)
                print(f"\nAnalyzer Result: {analyzer_result}")
                break  # Success, exit retry loop
            except RuntimeError as e:
                if "empty content" in str(e).lower() and attempt < max_agent_retries - 1:
                    print(f"\n[AGENT RECOVERY] Empty response error, retrying ({attempt + 1}/{max_agent_retries})...")
                    continue
                else:
                    print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
                    analyzer_result = {
                        "status": "partial",
                        "error": str(e),
                        "handler_file": handler_file,
                        "line_number": 0,
                        "vulnerable_code": "",
                        "user_input": "",
                        "sink": "",
                        "why_vulnerable": "Analysis failed due to model error"
                    }
                    break
            except Exception as e:
                print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
                analyzer_result = {
                    "status": "partial",
                    "error": str(e),
                    "handler_file": handler_file,
                    "line_number": 0,
                    "vulnerable_code": "",
                    "user_input": "",
                    "sink": "",
                    "why_vulnerable": "Analysis failed due to unexpected error"
                }
                break

        # Parse analyzer result
        if isinstance(analyzer_result, str):
            try:
                analyzer_result = ast.literal_eval(analyzer_result)
            except:
                try:
                    analyzer_result = json.loads(analyzer_result)
                except:
                    analyzer_result = {"status": "partial", "notes": "Could not parse analyzer result"}

        # Combine results for final output
        print("\n" + "=" * 80)
        print("FINAL COMBINED RESULT")
        print("=" * 80)

        final_result = {
            "status": analyzer_result.get("status", "partial"),
            "finding": tracer_result.get("finding", {}),
            "request": tracer_result.get("request", {}),
            "trace": {
                "routing_file": tracer_result.get("routing_file", ""),
                "handler_file": tracer_result.get("handler_file", ""),
                "handler_name": tracer_result.get("handler_name", ""),
                "route_definition": tracer_result.get("route_definition", []),
            },
            "vulnerability_location": {
                "file": analyzer_result.get("handler_file", ""),
                "function_name": analyzer_result.get("function_name", ""),
                "line_number": analyzer_result.get("line_number", 0),
                "vulnerable_code": analyzer_result.get("vulnerable_code", ""),
                "user_input": analyzer_result.get("user_input", ""),
                "sink": analyzer_result.get("sink", ""),
                "why_vulnerable": analyzer_result.get("why_vulnerable", ""),
            }
        }
        print(json.dumps(final_result, indent=2))

        # Also save to file
        output_file = OUTPUT_DIR / f"analyzer_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        output_file.write_text(json.dumps(final_result, indent=2), encoding="utf-8")
        print(f"\nResult saved to: {output_file}")

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


if __name__ == "__main__":
    main()
