import sys, re
from loguru import logger
import os
from datetime import datetime
from smolagents import CodeAgent, OpenAIServerModel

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

# Open the log file and redirect stdout
logger = OutputLogger(log_filename)
sys.stdout = logger


# 1. Setup the Model using your company's LiteLLM Proxy
# SmolAgents uses LiteLLMModel to handle OpenAI-compatible custom base_urls
model = OpenAIServerModel(
    model_id="gpt-5",  # Use the exact string you used in LangChain
    api_base="https://litellm.wenni.io/v1",  # Note: most proxies need /v1 at the end
    api_key="sk-H8rMU8s-RhtY23g_E2bP5A"
)

# Initialize the agent
agent = CodeAgent(
    tools=[], 
    model=model, 
    additional_authorized_imports=["os", "pathlib", "glob", "re", "json", "posixpath", "ntpath"],
    executor_kwargs={"additional_functions": {"open": open}}
)

# 3. The First Task: Building the Map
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