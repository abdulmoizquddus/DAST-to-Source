"""
Security Vulnerability Analyzer - LangChain Version
====================================================
Analyzes handler files to find vulnerable code based on DAST findings.
Uses LangChain with AWS Bedrock for the agent implementation.

Usage:
    python agent_vuln_analyzer_langchain.py --tracer-result result.json --project myapp --codebase ./src
    python agent_vuln_analyzer_langchain.py --tracer-result - --project myapp --codebase ./src  # Read from stdin
"""

import ast
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Type, Annotated

# === CONFIGURATION ===
BASE_DIR = Path(__file__).resolve().parent.parent  # Go up one level from agents/
DB_DIR = BASE_DIR / "database"
QUERY_SCRIPT = DB_DIR / "query_ast_database.py"
SKILLS_DIR = BASE_DIR / "skills"

# Add parent directory to path for tools imports
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import boto3
from botocore.config import Config
from langchain_aws import ChatBedrock
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_core.tools import BaseTool
from langchain_core.messages import HumanMessage, AIMessage, ToolMessage
from pydantic import BaseModel, Field

# Import tool configuration
from tools import configure as configure_tools
from tools import config as tools_config

# Import centralized config
from agents.config import (
    AWS_PROFILE as PROFILE_NAME,
    AWS_REGION as REGION,
    BEDROCK_MODEL_ID as MODEL_ID,
    BEDROCK_READ_TIMEOUT,
    BEDROCK_CONNECT_TIMEOUT,
)

# Runtime configuration (set via CLI args)
PROJECT_NAME: str = None
CODEBASE_PATH: Path = None


# === OUTPUT LOGGING ===
os.environ["FORCE_COLOR"] = "1"
OUTPUT_DIR = BASE_DIR / "filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = OUTPUT_DIR / f"langchain_analyzer_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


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

class ReadSkillInput(BaseModel):
    skill_name: str = Field(description="Name of the skill to load (e.g., 'vulnerability-analyzer')")


class ReadSkillTool(BaseTool):
    name: str = "read_skill"
    description: str = "Load a skill file containing instructions for analysis tasks. Use 'vulnerability-analyzer' for this task."
    args_schema: Type[BaseModel] = ReadSkillInput

    def _run(self, skill_name: str) -> str:
        if tools_config.SKILLS_DIR is None:
            return json.dumps({"error": "Skills directory not configured"})

        skill_path = tools_config.SKILLS_DIR / skill_name / "SKILL.md"

        if not skill_path.exists():
            return json.dumps({"error": f"Skill '{skill_name}' not found"})

        try:
            content = skill_path.read_text(encoding="utf-8")
            return json.dumps({
                "skill_name": skill_name,
                "content": content,
            })
        except Exception as e:
            return json.dumps({"error": f"Failed to read skill: {e}"})


class ReadCodeFileInput(BaseModel):
    file_path: str = Field(description="Relative path to the file within the codebase")
    max_lines: int = Field(default=500, description="Maximum number of lines to read")


class ReadCodeFileTool(BaseTool):
    name: str = "read_code_file"
    description: str = "Read a source file from the project codebase. Returns file content with line count information."
    args_schema: Type[BaseModel] = ReadCodeFileInput

    def _run(self, file_path: str, max_lines: int = 500) -> str:
        if tools_config.CODEBASE_PATH is None:
            return json.dumps({"error": "Codebase path not configured"})

        if Path(file_path).is_absolute():
            full_path = Path(file_path)
        else:
            full_path = tools_config.CODEBASE_PATH / file_path

        if not full_path.exists():
            extensions = ['.ts', '.js', '.tsx', '.jsx', '.py', '.java', '.php', '.rb', '.go', '.cs']
            base_path = tools_config.CODEBASE_PATH / file_path.lstrip("./")

            for ext in extensions:
                test_path = Path(str(base_path) + ext)
                if test_path.exists():
                    full_path = test_path
                    break
            else:
                return json.dumps({"error": f"File not found: {file_path}"})

        try:
            with full_path.open("r", encoding="utf-8", errors="ignore") as f:
                all_lines = f.readlines()

            total_lines = len(all_lines)
            lines = [line.rstrip("\n") for line in all_lines[:max_lines]]

            return json.dumps({
                "file_path": str(full_path.relative_to(tools_config.CODEBASE_PATH)),
                "content": "\n".join(lines),
                "lines_read": len(lines),
                "total_lines": total_lines,
                "truncated": max_lines < total_lines,
            })
        except Exception as e:
            return json.dumps({"error": f"Failed to read file: {e}"})


class SearchInFileInput(BaseModel):
    file_content: str = Field(description="Content of the file to search in (from read_code_file)")
    search_terms: list = Field(description="List of terms to search for")


class SearchInFileTool(BaseTool):
    name: str = "search_in_file"
    description: str = "Search for terms in file content and return matching lines with line numbers."
    args_schema: Type[BaseModel] = SearchInFileInput

    def _run(self, file_content: str, search_terms: list) -> str:
        if isinstance(file_content, str):
            try:
                data = json.loads(file_content)
                file_content = data.get('content', file_content)
            except:
                pass

        if not file_content:
            return json.dumps({'error': 'No content provided'})

        lines = file_content.split("\n")
        matches = []

        for line_num, line in enumerate(lines, 1):
            line_lower = line.lower()
            for term in search_terms:
                if term.lower() in line_lower:
                    matches.append({
                        "line_number": line_num,
                        "content": line.strip(),
                        "matched_term": term,
                    })
                    break

        return json.dumps({
            "total_matches": len(matches),
            "matches": matches[:50],
            "search_terms": search_terms,
        })


class GetLinesAroundInput(BaseModel):
    file_content: str = Field(description="Content of the file (from read_code_file)")
    line_number: int = Field(description="The center line number to get context around")
    context: int = Field(default=5, description="Number of lines before and after")


class GetLinesAroundTool(BaseTool):
    name: str = "get_lines_around"
    description: str = "Get lines around a specific line number for context. Useful for examining code around a potential vulnerability."
    args_schema: Type[BaseModel] = GetLinesAroundInput

    def _run(self, file_content: str, line_number: int, context: int = 5) -> str:
        if isinstance(file_content, str):
            try:
                data = json.loads(file_content)
                file_content = data.get('content', file_content)
            except:
                pass

        if not file_content:
            return json.dumps({'error': 'No content provided'})

        lines = file_content.split("\n")
        total_lines = len(lines)

        start = max(0, line_number - context - 1)
        end = min(total_lines, line_number + context)

        context_lines = []
        for i in range(start, end):
            context_lines.append({
                "line_number": i + 1,
                "content": lines[i],
                "is_target": (i + 1) == line_number,
            })

        return json.dumps({
            "target_line": line_number,
            "context_lines": context_lines,
            "total_lines_in_file": total_lines,
        })


class SubmitVulnerabilityInput(BaseModel):
    file_content: str = Field(description="Content of the source file (from read_code_file)")
    handler_file: str = Field(description="Path to the handler file")
    line_number: int = Field(description="The line number of the vulnerable code")
    function_name: str = Field(description="Name of the function/class/method containing the vulnerability")
    user_input: str = Field(description="How user input enters the vulnerable code")
    sink: str = Field(description="The dangerous function/operation")
    why_vulnerable: str = Field(description="Explanation of why this code is vulnerable")


class SubmitVulnerabilityTool(BaseTool):
    name: str = "submit_vulnerability"
    description: str = "Submit a verified vulnerability finding. This tool automatically extracts the correct code from the file at the specified line number."
    args_schema: Type[BaseModel] = SubmitVulnerabilityInput

    def _run(
        self,
        file_content: str,
        handler_file: str,
        line_number: int,
        function_name: str,
        user_input: str,
        sink: str,
        why_vulnerable: str
    ) -> str:
        if isinstance(file_content, str):
            try:
                data = json.loads(file_content)
                file_content = data.get('content', file_content)
            except:
                pass

        if not file_content:
            return json.dumps({'error': 'No file content provided', 'status': 'partial'})

        lines = file_content.split('\n')
        total_lines = len(lines)

        if line_number < 1 or line_number > total_lines:
            return json.dumps({
                'error': f'Line {line_number} out of range (file has {total_lines} lines)',
                'status': 'partial'
            })

        actual_code = lines[line_number - 1].strip()

        return json.dumps({
            'status': 'success',
            'handler_file': handler_file,
            'function_name': function_name,
            'line_number': line_number,
            'vulnerable_code': actual_code,
            'user_input': user_input,
            'sink': sink,
            'why_vulnerable': why_vulnerable
        })


# =============================================================================
# AGENT IMPLEMENTATION (Tool-calling approach)
# =============================================================================

SYSTEM_PROMPT = """You are a security vulnerability analyzer agent. Your task is to find the vulnerable code based on DAST findings.

Important guidelines:
1. First read the skill using read_skill('vulnerability-analyzer') to understand the analysis approach
2. You may be given multiple handler files - use the finding details to decide which file most likely contains the vulnerability
3. Read the chosen handler file using read_code_file
4. Search for relevant code patterns using search_in_file
5. Use get_lines_around to examine context around potential vulnerable lines
6. If the vulnerability is not in the first file you check, try another file
7. Submit your finding using submit_vulnerability once you locate the vulnerable code

You must find and submit exactly ONE vulnerability location. Stop after submitting."""


def run_agent(llm, tools, task: str, max_iterations: int = 10) -> dict:
    """Run the agent loop with tool calling."""

    # Create tools dict for lookup
    tools_dict = {tool.name: tool for tool in tools}

    # Bind tools to the LLM
    llm_with_tools = llm.bind_tools(tools)

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": task}
    ]

    total_input_tokens = 0
    total_output_tokens = 0

    for iteration in range(max_iterations):
        print(f"\n--- Iteration {iteration + 1} ---")

        # Get LLM response
        response = llm_with_tools.invoke(messages)

        # Track token usage (check both new and old LangChain formats)
        if hasattr(response, 'usage_metadata') and response.usage_metadata:
            total_input_tokens += response.usage_metadata.get('input_tokens', 0)
            total_output_tokens += response.usage_metadata.get('output_tokens', 0)
        elif hasattr(response, 'response_metadata') and response.response_metadata:
            usage = response.response_metadata.get('usage', {})
            total_input_tokens += usage.get('input_tokens', 0)
            total_output_tokens += usage.get('output_tokens', 0)
        print(f"Assistant: {response.content[:500] if response.content else '[No text content]'}...")

        # Check for tool calls
        if not response.tool_calls:
            # No tool calls - agent is done
            print("\n[Agent finished - no more tool calls]")

            # Try to extract JSON from response
            if response.content:
                try:
                    # Look for JSON in the response
                    content = response.content
                    json_match = re.search(r'\{[^{}]*"status"[^{}]*\}', content, re.DOTALL)
                    if json_match:
                        return json.loads(json_match.group())

                    # Try parsing the whole content
                    return json.loads(content)
                except:
                    pass

            print(f"[Token Usage] Input: {total_input_tokens}, Output: {total_output_tokens}")
            return {
                "status": "partial",
                "notes": "Agent finished without structured output",
                "raw_output": response.content,
                "token_usage": {
                    "input_tokens": total_input_tokens,
                    "output_tokens": total_output_tokens,
                }
            }

        # Add assistant message to history
        messages.append(response)

        # Process each tool call
        for tool_call in response.tool_calls:
            tool_name = tool_call["name"]
            tool_args = tool_call["args"]
            tool_id = tool_call["id"]

            print(f"\n[Tool Call] {tool_name}")
            print(f"  Args: {json.dumps(tool_args, indent=2)[:200]}...")

            if tool_name in tools_dict:
                try:
                    result = tools_dict[tool_name]._run(**tool_args)
                    print(f"  Result: {result[:300]}...")
                except Exception as e:
                    result = json.dumps({"error": str(e)})
                    print(f"  Error: {e}")
            else:
                result = json.dumps({"error": f"Unknown tool: {tool_name}"})

            # Add tool result to messages
            messages.append(ToolMessage(content=result, tool_call_id=tool_id))

            # Check if this was submit_vulnerability
            if tool_name == "submit_vulnerability":
                try:
                    result_data = json.loads(result)
                    if result_data.get("status") == "success":
                        print("\n[Vulnerability submitted successfully]")
                        print(f"[Token Usage] Input: {total_input_tokens}, Output: {total_output_tokens}")
                        result_data["token_usage"] = {
                            "input_tokens": total_input_tokens,
                            "output_tokens": total_output_tokens,
                        }
                        return result_data
                except:
                    pass

    print(f"\n[Agent reached max iterations ({max_iterations})]")
    print(f"[Token Usage] Input: {total_input_tokens}, Output: {total_output_tokens}")
    return {
        "status": "partial",
        "notes": f"Reached max iterations ({max_iterations})",
        "token_usage": {
            "input_tokens": total_input_tokens,
            "output_tokens": total_output_tokens,
        }
    }


# =============================================================================
# ANALYZER TASK GENERATOR
# =============================================================================
def get_analyzer_task(tracer_result: dict, handler_files: list, handler_names: list) -> str:
    """Generate analyzer task with all handler files for the agent to choose from."""
    # Build handler files list for the prompt
    handlers_info = []
    for idx, hf in enumerate(handler_files):
        name = handler_names[idx] if idx < len(handler_names) else "Unknown"
        handlers_info.append(f"  {idx + 1}. {hf} (handler: {name})")
    handlers_list = "\n".join(handlers_info)

    return f"""Analyze the handler files to find the vulnerable code.

## FINDING DETAILS (from DAST report)

Vulnerability: {tracer_result.get('finding', {}).get('vulnerability', 'Unknown')}
Summary: {tracer_result.get('finding', {}).get('summary', '')}
Implication: {tracer_result.get('finding', {}).get('implication', '')}
Recommendation: {tracer_result.get('finding', {}).get('recommendation', '')}
Endpoint: {tracer_result.get('request', {}).get('endpoint', '')}
Method: {tracer_result.get('request', {}).get('method', '')}

## HANDLER FILES (in execution order)

Routing File: {tracer_result.get('routing_file', 'Unknown')}
Route Definition: {tracer_result.get('route_definition', [])}

Available handler files:
{handlers_list}

## INSTRUCTIONS

1. First, read the 'vulnerability-analyzer' skill to understand the analysis methodology
2. Based on the finding details above (vulnerability type, summary, implication, recommendation), decide which handler file is most likely to contain the vulnerable code
3. Read that handler file using read_code_file
4. Search for vulnerable code patterns using search_in_file
5. Use get_lines_around to examine context around potential vulnerable lines
6. If you don't find the vulnerability in the first file, try the next most likely file
7. Once you find the vulnerability, use submit_vulnerability to report your finding

The vulnerability is in ONE of these files. Analyze the finding details to determine which file to check first."""


def get_handler_files_from_tracer(tracer_result: dict) -> list:
    """Extract handler files from tracer result, supporting both old and new formats."""
    # New format: handler_files as a list
    handler_files = tracer_result.get('handler_files', [])
    if handler_files and isinstance(handler_files, list):
        return handler_files

    # Old format: single handler_file
    handler_file = tracer_result.get('handler_file')
    if handler_file and handler_file != "Not found":
        return [handler_file]

    return []


def get_handler_names_from_tracer(tracer_result: dict) -> list:
    """Extract handler names from tracer result, supporting both old and new formats."""
    # New format: handler_names as a list
    handler_names = tracer_result.get('handler_names', [])
    if handler_names and isinstance(handler_names, list):
        return handler_names

    # Old format: single handler_name
    handler_name = tracer_result.get('handler_name')
    if handler_name and handler_name != "Not extracted":
        return [handler_name]

    return []


# =============================================================================
# MAIN
# =============================================================================
def parse_args():
    """Parse command line arguments."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Security Vulnerability Analyzer - LangChain Version",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent_vuln_analyzer_langchain.py --tracer-result result.json --project myapp --codebase ./src
  python agent_vuln_analyzer_langchain.py --tracer-result - --project myapp --codebase ./src  # stdin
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


def load_tracer_result_from_file(source: str) -> dict:
    """Load tracer result from file or stdin."""
    if source == "-":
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


def run(tracer_result: dict, project: str, codebase: Path) -> dict:
    """
    Core analyzer logic. Can be called programmatically by orchestrator.

    Args:
        tracer_result: Result dict from tracer agent (or loaded from file)
        project: Project name (must match a project in the AST database)
        codebase: Path to the project codebase directory

    Returns:
        dict with analysis results including vulnerability location
    """
    global PROJECT_NAME, CODEBASE_PATH

    PROJECT_NAME = project
    CODEBASE_PATH = codebase.resolve()

    if not CODEBASE_PATH.exists():
        return {"status": "failed", "error": f"Codebase path not found: {CODEBASE_PATH}"}

    if not SKILLS_DIR.exists():
        return {"status": "failed", "error": f"Skills directory not found: {SKILLS_DIR}"}

    # Validate tracer result
    if tracer_result.get("status") == "failed":
        return {"status": "failed", "error": "Tracer result indicates failure", "tracer_result": tracer_result}

    # Get handler files (supports both single and multiple)
    handler_files = get_handler_files_from_tracer(tracer_result)
    handler_names = get_handler_names_from_tracer(tracer_result)

    if not handler_files:
        return {"status": "failed", "error": "No handler files in tracer result", "tracer_result": tracer_result}

    # Configure the tools with runtime paths
    configure_tools(
        skills_dir=SKILLS_DIR,
        csv_file=None,
        codebase_path=CODEBASE_PATH,
        db_dir=DB_DIR,
        query_script=QUERY_SCRIPT,
    )

    # Initialize logger
    logger = OutputLogger(LOG_FILE)
    sys.stdout = logger

    try:
        print(f"--- LangChain Vulnerability Analyzer Started: {datetime.now()} ---")
        print(f"Project: {PROJECT_NAME}")
        print(f"Codebase: {CODEBASE_PATH}")
        print(f"Handler Files: {handler_files}")
        print(f"Handler Names: {handler_names}")
        print(f"Vulnerability: {tracer_result.get('finding', {}).get('vulnerability', 'Unknown')}")
        print("=" * 80)

        # Initialize Bedrock LLM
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
                "max_tokens": 8000,
            },
        )

        # Create tools
        tools = [
            ReadSkillTool(),
            ReadCodeFileTool(),
            SearchInFileTool(),
            GetLinesAroundTool(),
            SubmitVulnerabilityTool(),
        ]

        # Run the agent with all handler files - let it decide which to analyze
        print("\n" + "=" * 80)
        print(f"ANALYZING {len(handler_files)} HANDLER FILE(S)")
        for idx, hf in enumerate(handler_files):
            hn = handler_names[idx] if idx < len(handler_names) else "Unknown"
            print(f"  {idx + 1}. {hf} (handler: {hn})")
        print("=" * 80)

        analyzer_task = get_analyzer_task(tracer_result, handler_files, handler_names)

        try:
            analyzer_result = run_agent(llm, tools, analyzer_task, max_iterations=15)
            print(f"\nAgent Result: {json.dumps(analyzer_result, indent=2)}")

        except Exception as e:
            print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()
            analyzer_result = {
                "status": "partial",
                "error": str(e),
                "token_usage": {"input_tokens": 0, "output_tokens": 0},
            }

        # Determine status
        overall_status = analyzer_result.get("status", "partial")

        # Combine results for final output
        print("\n" + "=" * 80)
        print("FINAL COMBINED RESULT")
        print("=" * 80)

        final_result = {
            "status": overall_status,
            "finding": tracer_result.get("finding", {}),
            "request": tracer_result.get("request", {}),
            "trace": {
                "routing_file": tracer_result.get("routing_file", ""),
                "handler_files": handler_files,
                "handler_names": handler_names,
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
            },
            "token_usage": analyzer_result.get("token_usage", {"input_tokens": 0, "output_tokens": 0}),
        }
        print(json.dumps(final_result, indent=2))

        # Save to file
        output_file = OUTPUT_DIR / f"langchain_analyzer_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        output_file.write_text(json.dumps(final_result, indent=2), encoding="utf-8")
        print(f"\nResult saved to: {output_file}")

        return final_result

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


def main():
    """CLI entry point - parses args and calls run()"""
    args = parse_args()

    # Load tracer result from file
    tracer_result = load_tracer_result_from_file(args.tracer_result)

    result = run(
        tracer_result=tracer_result,
        project=args.project,
        codebase=Path(args.codebase),
    )

    return result


if __name__ == "__main__":
    main()
