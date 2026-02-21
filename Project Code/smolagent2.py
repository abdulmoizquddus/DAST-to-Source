import os
import json
import boto3
from smolagents import CodeAgent, tool
from smolagents.models import Model, ChatMessage
from datetime import datetime
import sys, re

# 1. FORCE THE COLORS (This is the "magic" line for smolagents)
os.environ["FORCE_COLOR"] = "1" 

# 2. Setup Output
output_dir = "output"
os.makedirs(output_dir, exist_ok=True)
log_filename = os.path.join(output_dir, f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")

# 3. The "Format-Preserving" Tee
class OutputLogger:
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.log_file = open(filename, "w", encoding="utf-8")
        # Regex to remove color codes from the text file only
        self.ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

    def write(self, message):
        self.terminal.write(message) # Prints to console WITH color
        self.log_file.write(self.ansi_escape.sub('', message)) # Saves to file WITHOUT color codes

    def flush(self):
        self.terminal.flush()
        self.log_file.flush()


logger = OutputLogger(log_filename)
sys.stdout = logger

PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"



# BEDROCK MODEL WRAPPER

class BedrockModel(Model):
    def __init__(self):
        super().__init__()
        session = boto3.Session(profile_name=PROFILE_NAME)
        self.client = session.client("bedrock-runtime", region_name=REGION)

    def generate(self, messages, **kwargs):
        system_prompt = None
        bedrock_messages = []

        for m in messages:
            # Extract system separately
            if m.role == "system":
                system_prompt = m.content
                continue

            # Claude only allows user/assistant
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
            # "cache_control": {
            # "type": "ephemeral"
            # }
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


@tool
def read_file(path: str) -> str:
    """
    Read a file from the local project directory.

    Args:
        path (str): Absolute or relative path to the file.

    Returns:
        str: File content as text.
    """
    if not os.path.isfile(path):
        return "File not found"
    with open(path, "r", errors="ignore") as f:
        return f.read()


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


# CREATE AGENT

model = BedrockModel()

agent = CodeAgent(
    tools=[read_file, list_dir],
    model=model,
    additional_authorized_imports=[
        "os",
        "pathlib",
        "glob",
        "re",
        "json",
        "posixpath",
        "ntpath",
        "collections",
        "itertools"
    ],
)


#PROMT
source_code_path = "./DVWA-master" # Path to your source code

task = f"""
1. Explore the directory '{source_code_path}' to determine the project's language and framework.
2. Search for configuration files or directory structures that indicate how the application handles web routing.
3. Identify the mapping between URL endpoints and the source code files/functions that process them. 
4. If the framework uses file-based routing, map the folder structure to URLs. If it uses code-based routing, search for routing patterns (like decorators or route definitions) using string matching.
5. Return a JSON object with: 
   - "detected_language": the language found
   - "framework": the framework name
   - "mapping": a dictionary of {{ "endpoint": "file_path_or_location" }}
"""


try:
    print(f"--- Experiment Started: {datetime.now()} ---")
    agent.run(task)
finally:
    # Always close the file and reset the terminal
    sys.stdout = sys.__stdout__
    logger.log_file.close()