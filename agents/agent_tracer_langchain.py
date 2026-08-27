"""
Security Code Tracer - LangChain Version
=========================================
Traces DAST findings to source code handler files.
Uses a modular skill system with logic in /skills/ markdown files.

Usage:
    python agent_tracer_langchain.py --csv findings.csv --project myapp --codebase ./src

Output can be piped to agent_vuln_analyzer.py for vulnerability analysis.
"""

import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Type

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
from langchain_core.messages import ToolMessage
from langchain_core.tools import BaseTool
from pydantic import BaseModel, Field

# Import centralized config
from agents.config import (
    AWS_PROFILE as PROFILE_NAME,
    AWS_REGION as REGION,
    BEDROCK_MODEL_ID as MODEL_ID,
    BEDROCK_READ_TIMEOUT,
    BEDROCK_CONNECT_TIMEOUT,
)

# Runtime configuration (set via CLI args)
CSV_FILE: Path = None
PROJECT_NAME: str = None
CODEBASE_PATH: Path = None


# === OUTPUT LOGGING ===
os.environ["FORCE_COLOR"] = "1"
OUTPUT_DIR = BASE_DIR / "filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = OUTPUT_DIR / f"langchain_tracer_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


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
    skill_name: str = Field(description="Name of the skill to load (e.g., 'tracer-workflow')")


class ReadSkillTool(BaseTool):
    name: str = "read_skill"
    description: str = "Load a skill file from the skills directory. Skills contain instructions for specific analysis tasks."
    args_schema: Type[BaseModel] = ReadSkillInput

    def _run(self, skill_name: str) -> str:
        if skill_name.endswith('.md'):
            skill_path = SKILLS_DIR / skill_name
        else:
            skill_path = SKILLS_DIR / skill_name / "SKILL.md"

        if not skill_path.exists():
            alternatives = [
                SKILLS_DIR / f"{skill_name}.md",
                SKILLS_DIR / skill_name / "README.md",
            ]
            for alt in alternatives:
                if alt.exists():
                    skill_path = alt
                    break
            else:
                available = [d.name for d in SKILLS_DIR.iterdir() if d.is_dir()]
                return json.dumps({
                    "error": f"Skill '{skill_name}' not found",
                    "available_skills": available,
                })

        try:
            content = skill_path.read_text(encoding="utf-8")
            return json.dumps({
                "skill_name": skill_name,
                "content": content,
                "path": str(skill_path),
            })
        except Exception as e:
            return json.dumps({"error": f"Failed to read skill: {e}"})


class ExtractDastFindingDetailsInput(BaseModel):
    finding_index: int = Field(default=0, description="Index of the finding to extract (default 0 for first)")


class ExtractDastFindingDetailsTool(BaseTool):
    name: str = "extract_dast_finding_details"
    description: str = "Extract complete details from a DAST finding including parsed request info."
    args_schema: Type[BaseModel] = ExtractDastFindingDetailsInput

    def _run(self, finding_index: int = 0) -> str:
        from tools.dast_tools import read_findings_from_csv, extract_dast_request
        from tools import config
        config.CSV_FILE = CSV_FILE

        findings = read_findings_from_csv()
        if not findings or finding_index >= len(findings):
            return json.dumps({"error": f"Finding at index {finding_index} not found"})

        finding = findings[finding_index]
        request_info = extract_dast_request(finding)

        return json.dumps({
            "vulnerability": finding.get('observation', ''),
            "severity": finding.get('severity', ''),
            "summary": finding.get('summary', ''),
            "implication": finding.get('implication', ''),
            "recommendation": finding.get('recommendation', ''),
            "method": request_info.get('method', ''),
            "endpoint": request_info.get('endpoint', ''),
            "host": request_info.get('host', ''),
        })


class SearchRouteInProjectInput(BaseModel):
    project_name: str = Field(description="Name of the project in the AST database")
    endpoint: str = Field(description="The endpoint path to find (e.g., '/rest/products/6/reviews')")
    method: str = Field(description="HTTP method (e.g., 'GET', 'POST', 'PUT')")


class SearchRouteInProjectTool(BaseTool):
    name: str = "search_route_in_project"
    description: str = "Search for a route definition across all routing files in a project. Uses the project's routing style for framework-specific matching."
    args_schema: Type[BaseModel] = SearchRouteInProjectInput

    def _run(self, project_name: str, endpoint: str, method: str) -> str:
        from tools import config
        config.CODEBASE_PATH = CODEBASE_PATH
        config.DB_DIR = DB_DIR
        config.QUERY_SCRIPT = QUERY_SCRIPT

        from tools.ast_tools import get_project_metadata
        from tools.file_tools import read_code_file
        from tools.route_tools import find_route_in_file, detect_routing_style

        metadata = get_project_metadata(project_name)
        routing_files = metadata.get('routing_files', [])
        routing_style = metadata.get('routing_style', None)

        if not routing_files:
            return json.dumps({
                "found": False,
                "error": "No routing files found in project metadata",
                "routing_files": [],
                "routing_style": routing_style
            })

        for routing_file in routing_files:
            file_result = read_code_file(routing_file, max_lines=5000)

            if 'error' in file_result:
                continue

            content = file_result['content']

            effective_style = routing_style
            if not effective_style:
                detection = detect_routing_style(content)
                if detection.get('detected'):
                    effective_style = detection['primary']

            route_result = find_route_in_file(content, endpoint, method, effective_style)

            if route_result['total_matches'] > 0:
                matches = route_result['matches']
                handler_name = None

                method_lower = method.lower()
                for match in matches:
                    content_lower = match.get('content', '').lower()
                    if f'.{method_lower}(' in content_lower:
                        if match.get('handler_name'):
                            handler_name = match['handler_name']
                            break

                if not handler_name:
                    for match in matches:
                        if match.get('handler_name'):
                            handler_name = match['handler_name']
                            break

                return json.dumps({
                    "found": True,
                    "routing_file": routing_file,
                    "routing_style": effective_style,
                    "route_matches": matches,
                    "handler_name": handler_name,
                    "file_content": content,
                    "searched_files": routing_files
                })

        return json.dumps({
            "found": False,
            "error": "Route not found in any routing file",
            "searched_files": routing_files,
            "routing_style": routing_style
        })


class LocateHandlerFileInput(BaseModel):
    handler_name: str = Field(description="Name of the handler function")
    project_name: str = Field(description="Name of the project in the AST database")
    routing_file_content: str = Field(default="", description="Optional content of routing file to search imports")
    routing_style: str = Field(default="", description="Optional framework hint (e.g., 'express', 'flask')")


class LocateHandlerFileTool(BaseTool):
    name: str = "locate_handler_file"
    description: str = "Find the file where a handler function is defined. First checks AST database, then falls back to import analysis."
    args_schema: Type[BaseModel] = LocateHandlerFileInput

    def _run(self, handler_name: str, project_name: str, routing_file_content: str = "", routing_style: str = "") -> str:
        from tools import config
        config.CODEBASE_PATH = CODEBASE_PATH
        config.DB_DIR = DB_DIR
        config.QUERY_SCRIPT = QUERY_SCRIPT

        from tools.ast_tools import find_definition, get_project_metadata
        from tools.route_tools import extract_handler_file_from_imports

        if isinstance(routing_file_content, dict):
            routing_file_content = routing_file_content.get('content', '')

        if not handler_name:
            return json.dumps({
                "found": False,
                "error": "No handler name provided"
            })

        effective_style = routing_style
        if not effective_style and project_name:
            metadata = get_project_metadata(project_name)
            effective_style = metadata.get('routing_style')

        definition = find_definition(handler_name, project_name)

        if definition and 'file' in definition:
            return json.dumps({
                "found": True,
                "handler_name": handler_name,
                "handler_file": definition['file'],
                "source": "ast_database",
                "definition": definition
            })

        if routing_file_content:
            import_result = extract_handler_file_from_imports(
                routing_file_content,
                handler_name,
                effective_style
            )

            if import_result.get('found'):
                return json.dumps({
                    "found": True,
                    "handler_name": handler_name,
                    "handler_file": import_result['file_path'],
                    "source": "import_analysis",
                    "import_statement": import_result.get('import_statement', ''),
                    "routing_style": effective_style
                })

        return json.dumps({
            "found": False,
            "handler_name": handler_name,
            "error": "Handler not found in AST database or imports"
        })


class GetProjectMetadataInput(BaseModel):
    project_name: str = Field(description="The project name to get metadata for")


class GetProjectMetadataTool(BaseTool):
    name: str = "get_project_metadata"
    description: str = "Query the database for project metadata including routing style and routing files."
    args_schema: Type[BaseModel] = GetProjectMetadataInput

    def _run(self, project_name: str) -> str:
        from tools import config
        config.DB_DIR = DB_DIR
        config.QUERY_SCRIPT = QUERY_SCRIPT

        from tools.ast_tools import get_project_metadata
        result = get_project_metadata(project_name)
        return json.dumps(result)


class ReadCodeFileInput(BaseModel):
    file_path: str = Field(description="Relative path to the file within the codebase")
    max_lines: int = Field(default=500, description="Maximum number of lines to read")
    offset: int = Field(default=0, description="Line number to start reading from (0-indexed)")


class ReadCodeFileTool(BaseTool):
    name: str = "read_code_file"
    description: str = "Read a source file from the project codebase. Use max_lines=5000 for routing files, 3000 for handler files."
    args_schema: Type[BaseModel] = ReadCodeFileInput

    def _run(self, file_path: str, max_lines: int = 500, offset: int = 0) -> str:
        from tools import config
        config.CODEBASE_PATH = CODEBASE_PATH

        from tools.file_tools import read_code_file
        result = read_code_file(file_path, max_lines, offset)
        return json.dumps(result)


class FindRouteInFileInput(BaseModel):
    file_content: str = Field(description="Content of the routing file")
    endpoint: str = Field(description="The endpoint path to find")
    method: str = Field(description="HTTP method (GET, POST, etc.)")
    routing_style: str = Field(default="", description="Optional framework hint")


class FindRouteInFileTool(BaseTool):
    name: str = "find_route_in_file"
    description: str = "Find route definition for an endpoint in a routing file. Supports Express, Flask, Django, FastAPI, Spring, Laravel, Rails, ASP.NET."
    args_schema: Type[BaseModel] = FindRouteInFileInput

    def _run(self, file_content: str, endpoint: str, method: str, routing_style: str = "") -> str:
        from tools.route_tools import find_route_in_file
        result = find_route_in_file(file_content, endpoint, method, routing_style or None)
        return json.dumps(result)


class FindDefinitionInput(BaseModel):
    name: str = Field(description="Name of the function, class, or method to find")
    project_name: str = Field(description="Project name to search in")
    node_type: str = Field(default="", description="Optional filter by node type (function, class, method)")


class FindDefinitionTool(BaseTool):
    name: str = "find_definition"
    description: str = "Search the AST database for a function, class, or method definition."
    args_schema: Type[BaseModel] = FindDefinitionInput

    def _run(self, name: str, project_name: str, node_type: str = "") -> str:
        from tools import config
        config.DB_DIR = DB_DIR
        config.QUERY_SCRIPT = QUERY_SCRIPT

        from tools.ast_tools import find_definition
        result = find_definition(name, project_name, node_type or "")
        return json.dumps(result)


class ExtractHandlerFileFromImportsInput(BaseModel):
    file_content: str = Field(description="Content of the file containing imports")
    handler_name: str = Field(description="Name of the handler function to find")
    routing_style: str = Field(default="", description="Optional framework hint")


class ExtractHandlerFileFromImportsTool(BaseTool):
    name: str = "extract_handler_file_from_imports"
    description: str = "Find where a handler function is imported from in a file."
    args_schema: Type[BaseModel] = ExtractHandlerFileFromImportsInput

    def _run(self, file_content: str, handler_name: str, routing_style: str = "") -> str:
        from tools.route_tools import extract_handler_file_from_imports
        result = extract_handler_file_from_imports(file_content, handler_name, routing_style or None)
        return json.dumps(result)


# =============================================================================
# AGENT IMPLEMENTATION
# =============================================================================

SYSTEM_PROMPT = """You are a security code tracer agent. Your task is to trace DAST findings to their source code handler files.

## Your Tools

- read_skill: Load workflow instructions from skills directory
- extract_dast_finding_details: Extract vulnerability and request details from CSV findings
- search_route_in_project: Search for route definitions in project routing files
- locate_handler_file: Find the file where a handler function is defined
- get_project_metadata: Get routing style and files from database
- read_code_file: Read source files from the codebase
- find_route_in_file: Find route definitions in file content
- find_definition: Search AST database for function/class definitions
- extract_handler_file_from_imports: Find where handlers are imported from

## Workflow

1. Extract DAST finding details (endpoint, method, vulnerability)
2. Search for the route definition in project routing files
3. Extract handler function names from the route matches
4. Locate handler files (via AST database or import analysis)
5. If multiple handlers exist for the same endpoint:
   - Handlers execute sequentially in the order they are defined
   - Trace each handler to its source file
   - Return ALL handler files in execution order
6. Return a list of all handler files (not just one)

## Output Format

Your final output should be a JSON object with:
- status: "success", "partial", or "failed"
- finding: vulnerability details
- request: method, endpoint, host
- routing_file: path to routing file
- route_definition: matched route content (all definitions for the endpoint)
- handler_names: list of handler function names in execution order
- handler_files: list of handler file paths in execution order"""


def run_agent(llm, tools, task: str, max_iterations: int = 15) -> dict:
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

            if response.content:
                # Try to extract JSON from the response
                # First try: look for JSON in code blocks
                code_block_match = re.search(r'```(?:json)?\s*(\{[\s\S]*?\})\s*```', response.content)
                if code_block_match:
                    try:
                        final_result = json.loads(code_block_match.group(1))
                    except json.JSONDecodeError:
                        pass

                # Second try: find JSON object with "status" key (non-greedy)
                if not final_result:
                    try:
                        # Find all potential JSON objects
                        json_candidates = re.findall(r'\{[^{}]*"status"[^{}]*\}', response.content)
                        for candidate in json_candidates:
                            try:
                                final_result = json.loads(candidate)
                                break
                            except json.JSONDecodeError:
                                continue
                    except:
                        pass

                # Third try: parse nested JSON more carefully
                if not final_result:
                    try:
                        # Look for JSON starting with {"status"
                        start_idx = response.content.find('{"status"')
                        if start_idx == -1:
                            start_idx = response.content.find('{\n    "status"')
                        if start_idx != -1:
                            # Find matching closing brace
                            brace_count = 0
                            end_idx = start_idx
                            for i, char in enumerate(response.content[start_idx:]):
                                if char == '{':
                                    brace_count += 1
                                elif char == '}':
                                    brace_count -= 1
                                    if brace_count == 0:
                                        end_idx = start_idx + i + 1
                                        break
                            json_str = response.content[start_idx:end_idx]
                            final_result = json.loads(json_str)
                    except:
                        pass

            print(f"[Token Usage] Input: {total_input_tokens}, Output: {total_output_tokens}")
            result = final_result or {
                "status": "partial",
                "final_message": response.content,
            }
            result["token_usage"] = {
                "input_tokens": total_input_tokens,
                "output_tokens": total_output_tokens,
            }
            return result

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

                    if tool_name == "locate_handler_file":
                        try:
                            parsed = json.loads(result)
                            if parsed.get('found'):
                                final_result = parsed
                        except:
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
        description="Security Code Tracer - LangChain Version",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent_tracer_langchain.py --csv findings.csv --project myapp --codebase ./src
  python agent_tracer_langchain.py -c ./reports/scan.csv -p webapp-v2 -b /path/to/code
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


def run(csv_file: Path, project: str, codebase: Path) -> dict:
    """
    Core tracer logic. Can be called programmatically by orchestrator.

    Args:
        csv_file: Path to CSV file containing DAST findings
        project: Project name (must match a project in the AST database)
        codebase: Path to the project codebase directory

    Returns:
        dict with tracer results including handler files
    """
    global CSV_FILE, PROJECT_NAME, CODEBASE_PATH

    CSV_FILE = csv_file.resolve()
    PROJECT_NAME = project
    CODEBASE_PATH = codebase.resolve()

    if not CSV_FILE.exists():
        return {"status": "failed", "error": f"CSV file not found: {CSV_FILE}"}

    if not CODEBASE_PATH.exists():
        return {"status": "failed", "error": f"Codebase path not found: {CODEBASE_PATH}"}

    if not SKILLS_DIR.exists():
        return {"status": "failed", "error": f"Skills directory not found: {SKILLS_DIR}"}

    logger = OutputLogger(LOG_FILE)
    sys.stdout = logger

    try:
        print(f"--- LangChain Tracer Agent Started: {datetime.now()} ---")
        print(f"Project: {PROJECT_NAME}")
        print(f"CSV: {CSV_FILE}")
        print(f"Codebase: {CODEBASE_PATH}")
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
                "max_tokens": 8000,
            },
        )

        tools = [
            ReadSkillTool(),
            ExtractDastFindingDetailsTool(),
            SearchRouteInProjectTool(),
            LocateHandlerFileTool(),
            GetProjectMetadataTool(),
            ReadCodeFileTool(),
            FindRouteInFileTool(),
            FindDefinitionTool(),
            ExtractHandlerFileFromImportsTool(),
        ]

        tracer_task = f"""
Trace the DAST finding's endpoint to its handler file.

PROJECT_NAME = '{PROJECT_NAME}'

## Workflow Steps

1. Extract the DAST finding details:
   - Call extract_dast_finding_details(finding_index=0)
   - Note the endpoint, method, and vulnerability type

2. Search for the route definition:
   - Call search_route_in_project(project_name="{PROJECT_NAME}", endpoint=<endpoint>, method=<method>)
   - This searches the project's routing files for the endpoint
   - Note: There may be multiple route definitions for the same endpoint (middleware chain)

3. Locate handler files:
   - Extract all handler names from the route matches
   - Use find_definition or locate_handler_file to find each handler's source file

4. If multiple handlers exist:
   - Handlers execute in the order they are defined in the routing file
   - Trace each handler to its source file using find_definition or locate_handler_file
   - Collect ALL handler files in execution order (do not pick just one)

5. Return a structured result:
   {{
       "status": "success" | "partial" | "failed",
       "finding": {{
           "vulnerability": "...",
           "severity": "...",
           "summary": "...",
           "implication": "...",
           "recommendation": "..."
       }},
       "request": {{
           "method": "...",
           "endpoint": "...",
           "host": "..."
       }},
       "routing_file": "path/to/routing/file",
       "route_definition": ["all matched route definitions in order"],
       "handler_names": ["list of handler function names in execution order"],
       "handler_files": ["list of handler file paths in execution order"]
   }}
"""

        print("\n" + "=" * 80)
        print("TRACER: Finding handler file...")
        print("=" * 80)

        try:
            tracer_result = run_agent(llm, tools, tracer_task, max_iterations=15)

            # Deduplicate handler_files while preserving order
            if 'handler_files' in tracer_result and isinstance(tracer_result['handler_files'], list):
                seen = set()
                unique_files = []
                for f in tracer_result['handler_files']:
                    if f not in seen:
                        seen.add(f)
                        unique_files.append(f)
                tracer_result['handler_files'] = unique_files

            print(f"\nTracer Result: {json.dumps(tracer_result, indent=2)}")

        except Exception as e:
            print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()
            tracer_result = {
                "status": "failed",
                "error": str(e),
                "finding": {},
                "request": {},
                "routing_file": "Not found",
                "route_definition": [],
                "handler_name": "Not extracted",
                "handler_file": "Not found",
                "token_usage": {"input_tokens": 0, "output_tokens": 0},
            }

        print("\n" + "=" * 80)
        if tracer_result.get("status") == "failed":
            print("TRACER FAILED")
        else:
            print("TRACER COMPLETED")
        print("=" * 80)
        print(json.dumps(tracer_result, indent=2))

        output_file = OUTPUT_DIR / f"tracer_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        output_file.write_text(json.dumps(tracer_result, indent=2), encoding="utf-8")
        print(f"\nResult saved to: {output_file}")

        return tracer_result

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


def main():
    """CLI entry point - parses args and calls run()"""
    args = parse_args()

    result = run(
        csv_file=Path(args.csv),
        project=args.project,
        codebase=Path(args.codebase),
    )

    return result


if __name__ == "__main__":
    main()
