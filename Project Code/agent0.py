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
output_dir = "output"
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

# Path to the AST parser script (relative to agent0.py)
PARSER_SCRIPT = "Tools/multi_language_ast_parser.py"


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


# CREATE AGENT
model = BedrockModel()

agent = CodeAgent(
    tools=[list_dir, run_ast_parser],
    model=model,
    additional_authorized_imports=["os", "re", "collections"],
    executor_kwargs={"timeout_seconds": 900},
)


# CONFIGURATION
source_code_path = "Test Codebases/juice-shop-master"  # Change to target codebase
ast_output_file = os.path.join(output_dir, f"ast_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")

task = f"""
You have two tools: list_dir and run_ast_parser.

Your goal: generate an AST for the codebase at '{source_code_path}'.

Steps:
1. Use list_dir to scan '{source_code_path}' (top level and a few subdirectories) to find what file extensions exist.
2. Map the extensions to language names using this table:
   .php → php | .py → python | .js/.jsx → javascript | .ts/.tsx → typescript
   .java → java | .c/.h → c | .cpp/.cc/.hpp → cpp | .rs → rust | .go → go
   .rb → ruby | .cs → c_sharp | .html/.htm → html | .css → css | .sh → bash
3. Call run_ast_parser with the detected languages, directory='{source_code_path}', and output_file='{ast_output_file}'.
4. Return the list of detected languages and the parser output.
"""

try:
    print(f"--- AST Generation Started: {datetime.now()} ---")
    result = agent.run(task)
    print(f"\n--- Done. AST saved to: {ast_output_file} ---")

finally:
    sys.stdout = sys.__stdout__
    logger.log_file.close()
