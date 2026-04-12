import csv
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

import boto3
from botocore.config import Config
from smolagents import CodeAgent, tool
from smolagents.models import ChatMessage, Model


# === CONFIGURATION ===
BASE_DIR = Path(__file__).resolve().parent
DB_DIR = BASE_DIR / "Database"
QUERY_SCRIPT = DB_DIR / "query_ast_database.py"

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
LOG_FILE = OUTPUT_DIR / f"agent_tracer_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


class OutputLogger:
    """Tee stdout to terminal and log file, stripping ANSI codes from file."""

    def __init__(self, filename: Path):
        self.terminal = sys.stdout
        self.log_file = open(filename, "w", encoding="utf-8")
        self.ansi_escape = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

    def write(self, message: str):
        self.terminal.write(message)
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
            "max_tokens": 5000,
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

                # Handle empty or error responses
                content = result.get("content", [])
                if not content:
                    print(f"[BEDROCK WARNING] Empty response (attempt {attempt + 1}/{max_retries})")
                    if attempt < max_retries - 1:
                        time.sleep(2)  # Wait before retry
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
# STEP 1: Read findings from CSV
# =============================================================================
@tool
def read_findings_from_csv() -> list:
    """
    Read security findings from the configured CSV file.
    Returns a LIST of findings that you can index directly with [0], [1], etc.

    Returns:
        list: List of finding dicts. Access first finding with result[0].
    """
    if CSV_FILE is None:
        return {"error": "CSV file not configured. Pass --csv argument."}
    path = Path(CSV_FILE)
    if not path.exists():
        return {"error": f"CSV file not found: {path}"}

    with path.open("r", encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    # Filter out empty rows
    findings = []
    for idx, row in enumerate(rows, start=1):
        if all((value or "").strip() == "" for value in row.values()):
            continue
        findings.append({
            "index": idx,
            "application": row.get("Application", "").strip(),
            "observation": row.get("Observations", "").strip(),
            "severity": row.get("Severity", "").strip(),
            "summary": row.get("Summary", "").strip(),
            "implication": row.get("Implication", "").strip(),
            "recommendation": row.get("Recommendation", "").strip(),
            "metadata": row.get("Metadata", "").strip(),
            "comment": row.get("Comment", "").strip(),
            "instance_details": row.get("Instance Details", "").strip(),
        })

    return findings


# =============================================================================
# STEP 2: Extract DAST request and endpoint from finding
# =============================================================================
@tool
def extract_dast_request(finding: dict) -> dict:
    """
    Extract DAST HTTP request details and endpoint from a finding.

    Args:
        finding (dict): A single finding from the CSV (use output from read_findings_from_csv).

    Returns:
        dict: Structured DAST request with method, path, host, query params, etc.
    """
    # Try Comment field first (usually contains full HTTP request)
    raw_request = finding.get("comment", "") or finding.get("instance_details", "")

    if not raw_request.strip():
        # Fallback: try to extract URL from metadata
        metadata = finding.get("metadata", "")
        url_match = re.search(r"URL\s*=\s*(https?://[^\s,]+)", metadata, re.IGNORECASE)
        if url_match:
            url = url_match.group(1).strip()
            parsed = urlparse(url)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            return {
                "method": "GET",
                "path": path,
                "endpoint": parsed.path or "/",
                "host": parsed.netloc,
                "referer": "",
                "query_params": dict(parse_qsl(parsed.query)),
                "raw_request": "",
            }
        return {"error": "No DAST request found in finding"}

    # Parse HTTP request line
    lines = [line.strip() for line in raw_request.splitlines() if line.strip()]
    if not lines:
        return {"error": "Empty request"}

    method = ""
    path = ""
    headers = {}

    # First line: GET /path HTTP/1.1
    request_match = re.match(
        r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s]+)\s+HTTP/\d(?:\.\d)?$",
        lines[0],
        re.IGNORECASE,
    )
    if request_match:
        method = request_match.group(1).upper()
        path = request_match.group(2)

    # Parse headers
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()

    parsed_path = urlparse(path)
    query_params = dict(parse_qsl(parsed_path.query))

    return {
        "method": method,
        "path": path,
        "endpoint": parsed_path.path or "/",
        "host": headers.get("host", ""),
        "referer": headers.get("referer", ""),
        "query_params": query_params,
        "raw_request": raw_request[:500],  # Truncate for context
    }


# =============================================================================
# STEP 3: Create tokens from endpoint
# =============================================================================
@tool
def tokenize_endpoint(endpoint: str) -> list:
    """
    Break an endpoint path into searchable tokens.
    Example: /vulnerabilities/brute/ -> ['vulnerabilities', 'brute']

    Args:
        endpoint (str): The endpoint path (e.g., '/career/about/page1').

    Returns:
        list: List of token strings. Use this list directly in search_ast_with_tokens.
    """
    parsed = urlparse(endpoint)
    path = parsed.path or ""

    tokens = []

    # Split path by / and extract meaningful segments
    for segment in path.split("/"):
        segment = segment.strip().lower()
        if not segment:
            continue
        # Further split by non-alphanumeric characters
        parts = re.split(r"[^a-z0-9_]+", segment)
        for part in parts:
            if part and len(part) > 1:  # Skip single characters
                tokens.append(part)

    # Also extract query parameter keys if present
    if parsed.query:
        for key, _ in parse_qsl(parsed.query):
            key = key.strip().lower()
            if key and len(key) > 1:
                tokens.append(key)

    # Remove duplicates while preserving order
    unique_tokens = []
    seen = set()
    for token in tokens:
        if token not in seen:
            seen.add(token)
            unique_tokens.append(token)

    return unique_tokens


# =============================================================================
# STEP 4: Query AST database iteratively with tokens
# =============================================================================
@tool
def search_ast_with_tokens(tokens: list, project_name: str = "") -> dict:
    """
    Query the AST database iteratively with each token.
    Returns the top 4-5 files with most matches across all tokens.

    Args:
        tokens (list): List of tokens to search for (from tokenize_endpoint).
        project_name (str): Optional project name to filter results.

    Returns:
        dict: Contains search results per token and ranked file list.
    """
    if not QUERY_SCRIPT.exists():
        return {"error": f"Query script not found: {QUERY_SCRIPT}"}

    if not tokens:
        return {"error": "No tokens provided"}

    # Track file match counts
    file_matches: dict[str, int] = {}
    token_results = []

    for token in tokens:
        # Build command: python query_ast_database.py search <token> [project]
        cmd = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "search", token]
        if project_name:
            cmd.append(project_name)

        result = subprocess.run(
            cmd,
            cwd=str(DB_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

        output = (result.stdout + "\n" + result.stderr).strip()

        # Parse output to extract file names
        # Expected format: | project | file.php | line | node_type | preview |
        files_found = []
        for line in output.splitlines():
            # Match table rows with file names
            match = re.match(r"^\|\s*[^|]+\|\s*([^|]+)\|\s*\d+\s*\|", line)
            if match:
                filename = match.group(1).strip()
                if filename and filename.lower() != "file":
                    files_found.append(filename)
                    file_matches[filename] = file_matches.get(filename, 0) + 1

        token_results.append({
            "token": token,
            "files_found": list(set(files_found)),
            "match_count": len(files_found),
            "raw_output": output[:1000],  # Truncate for context
        })

    # Rank files by total matches
    ranked_files = sorted(
        file_matches.items(),
        key=lambda x: x[1],
        reverse=True
    )[:5]  # Top 5 files

    return {
        "token_search_results": token_results,
        "top_files": [{"file": f, "total_matches": c} for f, c in ranked_files],
        "total_unique_files": len(file_matches),
    }


# =============================================================================
# STEP 5: Query project metadata (routing style/files)
# =============================================================================
@tool
def get_project_metadata(project_name: str) -> dict:
    """
    Query the database for project metadata including routing style and routing files.

    Args:
        project_name (str): The project name to get metadata for.

    Returns:
        dict: Project metadata including routing_style, routing_files, routing_reason.
    """
    if not QUERY_SCRIPT.exists():
        return {"error": f"Query script not found: {QUERY_SCRIPT}"}

    if not project_name:
        return {"error": "project_name is required"}

    # Use metadata_json command for structured output
    cmd = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "metadata_json", project_name]

    result = subprocess.run(
        cmd,
        cwd=str(DB_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    raw_output = (result.stdout or "").strip()

    if not raw_output:
        return {"error": result.stderr or "No output from metadata query"}

    # Parse JSON from output (skip connection banner)
    for line in raw_output.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                payload = json.loads(line)
                if "error" in payload:
                    return {"error": payload["error"]}

                rows = payload.get("rows", [])
                if not rows:
                    return {"error": f"No metadata found for project '{project_name}'"}

                row = rows[0]
                return {
                    "project_name": row.get("project_name", project_name),
                    "routing_style": row.get("routing_style", "Unknown"),
                    "routing_files": row.get("routing_files", []),
                    "routing_reason": row.get("routing_reason", ""),
                    "routing_evidence": row.get("routing_evidence", []),
                }
            except json.JSONDecodeError:
                continue

    return {"error": "Could not parse metadata output"}


# =============================================================================
# STEP 6: Read source files from the codebase
# =============================================================================
@tool
def read_source_file(file_path: str, max_lines: int = 500) -> dict:
    """
    Read a source file from the project codebase.
    Use this to read routing files and understand how routes map to handlers.

    Args:
        file_path (str): Relative path to the file within the codebase (e.g., 'routes/web.php').
        max_lines (int): Maximum number of lines to read (default 500).

    Returns:
        dict: Contains file content, line count, and status.
    """
    if CODEBASE_PATH is None:
        return {"error": "Codebase path not configured. Pass --codebase argument."}

    # Handle both relative and absolute paths
    if Path(file_path).is_absolute():
        full_path = Path(file_path)
    else:
        full_path = CODEBASE_PATH / file_path

    if not full_path.exists():
        # Try to find the file by searching common patterns
        possible_paths = [
            CODEBASE_PATH / file_path,
            CODEBASE_PATH / file_path.lstrip("/"),
            CODEBASE_PATH / file_path.lstrip("./"),
        ]
        for p in possible_paths:
            if p.exists():
                full_path = p
                break
        else:
            return {"error": f"File not found: {file_path}", "searched_paths": [str(p) for p in possible_paths]}

    if not full_path.is_file():
        return {"error": f"Not a file: {file_path}"}

    # Security check: ensure file is within codebase
    try:
        full_path.resolve().relative_to(CODEBASE_PATH.resolve())
    except ValueError:
        return {"error": "Access denied: file is outside codebase directory"}

    try:
        with full_path.open("r", encoding="utf-8", errors="ignore") as f:
            lines = []
            for i, line in enumerate(f, 1):
                if i > max_lines:
                    break
                lines.append(line.rstrip("\n"))

        return {
            "file_path": str(full_path.relative_to(CODEBASE_PATH)),
            "content": "\n".join(lines),
            "lines_read": len(lines),
            "truncated": len(lines) >= max_lines,
        }
    except Exception as e:
        return {"error": f"Failed to read file: {e}"}


# =============================================================================
# STEP 7: Search for function/class definition in AST database
# =============================================================================
@tool
def find_definition(name: str, project_name: str, node_type: str = "") -> dict:
    """
    Search the AST database for a function, class, or method definition.
    Use this to find where a handler function/class is defined.

    Args:
        name (str): Name of the function, class, or method to find.
        project_name (str): Project name to search in.
        node_type (str): Optional filter by node type (e.g., 'function', 'class', 'method').

    Returns:
        dict: Contains file path, line number, and context for the definition.
    """
    if not QUERY_SCRIPT.exists():
        return {"error": f"Query script not found: {QUERY_SCRIPT}"}

    # Search for the name in AST
    cmd = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "search", name]
    if project_name:
        cmd.append(project_name)

    result = subprocess.run(
        cmd,
        cwd=str(DB_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    output = (result.stdout + "\n" + result.stderr).strip()

    # Parse results
    definitions = []
    for line in output.splitlines():
        # Match table rows: | project | file | line | node_type | preview |
        match = re.match(
            r"^\|\s*([^|]+)\|\s*([^|]+)\|\s*(\d+)\s*\|\s*([^|]+)\|\s*([^|]*)\|",
            line
        )
        if match:
            proj, file, line_num, ntype, preview = [m.strip() for m in match.groups()]
            if file.lower() == "file":  # Skip header
                continue

            # Filter by node_type if specified
            if node_type and node_type.lower() not in ntype.lower():
                continue

            definitions.append({
                "file": file,
                "line": int(line_num),
                "node_type": ntype,
                "preview": preview,
            })

    if not definitions:
        return {"error": f"No definition found for '{name}'", "raw_output": output[:500]}

    return {
        "name": name,
        "definitions": definitions[:10],  # Top 10 matches
        "total_found": len(definitions),
    }


# =============================================================================
# STEP 8: Correlate routing + DAST request to find handler file (fallback)
# =============================================================================
@tool
def identify_handler_file(
    dast_request: dict,
    top_files: list,
    routing_metadata: dict,
) -> dict:
    """
    Analyze routing style and DAST request to identify which file handles the endpoint.

    Args:
        dast_request (dict): DAST request details (from extract_dast_request).
        top_files (list): Top matched files (from search_ast_with_tokens).
        routing_metadata (dict): Project routing metadata (from get_project_metadata).

    Returns:
        dict: Analysis result with the most likely handler file and reasoning.
    """
    routing_style = routing_metadata.get("routing_style", "Unknown")
    routing_files = routing_metadata.get("routing_files", [])
    endpoint = dast_request.get("endpoint", "")
    method = dast_request.get("method", "GET")

    analysis_notes = []

    # Extract endpoint path segments for matching
    path_segments = [s.lower() for s in endpoint.split("/") if s.strip()]

    analysis_notes.append(f"Routing Style: {routing_style}")
    analysis_notes.append(f"Endpoint: {endpoint}")
    analysis_notes.append(f"HTTP Method: {method}")
    analysis_notes.append(f"Path Segments: {path_segments}")

    # For CONVENTION-BASED routing, derive the handler path directly from the endpoint
    # e.g., /vulnerabilities/brute/ -> vulnerabilities/brute/index.php
    if routing_style.lower() in ["convention-based", "convention", "directory-based"]:
        # Build expected file path from endpoint
        endpoint_clean = endpoint.strip("/")

        # Infer file extension from project context
        inferred_ext = None

        # 1. Try to infer from routing files
        if routing_files:
            for rf in routing_files:
                ext = Path(rf).suffix
                if ext in [".php", ".js", ".ts", ".py", ".rb", ".go"]:
                    inferred_ext = ext
                    break

        # 2. Fallback: infer from top_files extensions
        if not inferred_ext and top_files:
            ext_counts = {}
            for file_info in top_files:
                filename = file_info.get("file", "")
                ext = Path(filename).suffix
                if ext:
                    ext_counts[ext] = ext_counts.get(ext, 0) + 1
            if ext_counts:
                inferred_ext = max(ext_counts, key=ext_counts.get)

        # Build expected handler path
        if inferred_ext:
            if inferred_ext == ".py":
                # Python uses __init__.py for package directories
                expected_handler = f"{endpoint_clean}/__init__.py"
            else:
                expected_handler = f"{endpoint_clean}/index{inferred_ext}"
        else:
            # No extension inferred - return path without assuming extension
            expected_handler = endpoint_clean

        analysis_notes.append(f"Convention-based routing: endpoint '{endpoint}' maps to '{expected_handler}'")

        # Build candidate list from top_files that match the endpoint path
        related_files = []
        for file_info in top_files:
            filename = file_info.get("file", "")
            if endpoint_clean.lower() in filename.lower():
                related_files.append({"file": filename, "score": file_info.get("total_matches", 0) + 50})

        return {
            "most_likely_file": expected_handler,
            "confidence_score": 90,
            "related_files": [f["file"] for f in related_files[:5]],
            "all_candidates": [{"file": expected_handler, "score": 90}] + related_files[:5],
            "routing_style": routing_style,
            "routing_files": routing_files,
            "analysis_notes": analysis_notes,
            "endpoint_analyzed": endpoint,
            "method_analyzed": method,
            "reasoning": f"Convention-based routing: URL path '{endpoint}' directly maps to file path '{expected_handler}'.",
        }

    # For other routing styles, use the scoring approach
    candidate_scores = {}

    for file_info in top_files:
        filename = file_info.get("file", "")
        match_count = file_info.get("total_matches", 0)
        score = match_count  # Base score from token matches

        filename_lower = filename.lower()

        # Boost if filename matches the LAST path segment (most specific)
        if path_segments:
            last_segment = path_segments[-1]
            if last_segment in filename_lower:
                score += 50
                analysis_notes.append(f"  +50: '{filename}' matches endpoint name '{last_segment}'")

        # Penalize routing/config files - they define routes but don't handle them
        for rf in routing_files:
            if filename_lower in rf.lower() or rf.lower() in filename_lower:
                score -= 30  # Penalize, not boost
                analysis_notes.append(f"  -30: '{filename}' is a routing config file, not handler")
                break

        # Boost controller/handler files
        if any(kw in filename_lower for kw in ["controller", "handler"]):
            score += 20

        candidate_scores[filename] = max(0, score)

    # Rank candidates
    ranked = sorted(candidate_scores.items(), key=lambda x: x[1], reverse=True)
    best_match = ranked[0] if ranked else ("Unknown", 0)

    return {
        "most_likely_file": best_match[0],
        "confidence_score": best_match[1],
        "all_candidates": [{"file": f, "score": s} for f, s in ranked[:5]],
        "routing_style": routing_style,
        "routing_files": routing_files,
        "analysis_notes": analysis_notes,
        "endpoint_analyzed": endpoint,
        "method_analyzed": method,
        "reasoning": f"Scored candidates based on token matches and endpoint specificity.",
    }


# =============================================================================
# MAIN
# =============================================================================
def parse_args():
    """Parse command line arguments."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Security Code Tracer - Trace DAST findings to source code",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent_tracer.py --csv findings.csv --project myapp --codebase ./src
  python agent_tracer.py -c ./reports/scan.csv -p webapp-v2 -b /path/to/code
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

    # Set global configuration
    CSV_FILE = Path(args.csv).resolve()
    PROJECT_NAME = args.project
    CODEBASE_PATH = Path(args.codebase).resolve()

    if not CSV_FILE.exists():
        print(f"Error: CSV file not found: {CSV_FILE}")
        sys.exit(1)

    if not CODEBASE_PATH.exists():
        print(f"Error: Codebase path not found: {CODEBASE_PATH}")
        sys.exit(1)

    model = BedrockModel()
    agent = CodeAgent(
        tools=[
            read_findings_from_csv,
            extract_dast_request,
            tokenize_endpoint,
            search_ast_with_tokens,
            get_project_metadata,
            read_source_file,
            find_definition,
            identify_handler_file,
        ],
        model=model,
        additional_authorized_imports=["json", "re", "collections"],
        executor_kwargs={"timeout_seconds": 900},
    )

    task = f"""
You are a security code tracer agent. Your goal is to trace DAST findings to the exact source code that handles the vulnerable endpoint.

Available tools:
- read_findings_from_csv(): Get security findings from CSV
- extract_dast_request(finding): Extract HTTP request details from a finding
- tokenize_endpoint(endpoint): Break endpoint into searchable tokens
- search_ast_with_tokens(tokens, project_name): Search AST database for matching code
- get_project_metadata(project_name): Get routing style and routing files
- read_source_file(file_path): Read actual source code from the codebase (returns dict with 'content', 'file_path', 'lines_read' or 'error')
- find_definition(name, project_name): Find where a function/class is defined in AST database
- identify_handler_file(...): Fallback heuristic matching (use only if other methods fail)

PROJECT: '{PROJECT_NAME}'

TASK: Trace the first DAST finding to its handler file.

CRITICAL RULES:
1. You MUST use the ACTUAL data from the CSV finding - never hardcode values
2. All vulnerability names, endpoints, and file paths must come from variables
3. Do NOT assume file extensions or directory structures - derive them from metadata

DATA STRUCTURES:

Finding dict keys: 'index', 'application', 'observation' (vulnerability name), 'severity', 'summary', 'implication', 'recommendation', 'metadata', 'comment', 'instance_details'

DAST request dict keys: 'method', 'path', 'endpoint', 'host', 'referer', 'query_params', 'raw_request'

Project metadata dict keys: 'project_name', 'routing_style', 'routing_files', 'routing_reason', 'routing_evidence'

STEP 1: Get the finding and extract request details
- Call read_findings_from_csv() and get findings[0]
- Call extract_dast_request(finding) to get endpoint and method
- Use finding['observation'] for vulnerability name (NOT 'name')
- Use finding['severity'] for severity

STEP 2: Get project metadata
- Call get_project_metadata(project_name='{PROJECT_NAME}')
- This gives you routing_style and routing_files

STEP 3: Identify the handler based on routing_style

For CONVENTION-BASED or DIRECTORY-BASED routing:
- The URL path maps to file system path
- Derive handler path from the endpoint variable
- Try common index files based on project type (check routing_files for hints about language)

For DECLARATIVE, IMPERATIVE, or CONFIG-BASED routing:
- Read the routing files using read_source_file()
- Analyze the routing definitions to find which handler/controller handles the endpoint
- Use find_definition() to locate where the handler is defined

For UNKNOWN routing:
- Use search_ast_with_tokens() with tokens from the endpoint
- Use identify_handler_file() as fallback

STEP 4: Verify the handler file
- Use read_source_file() to confirm the file exists
- The function returns a dict - check for 'error' key to detect failures

STEP 5: Output the trace result
- Print all findings using the ACTUAL variable values
- Call final_answer() with a dict containing all trace information

Remember: Every value in your output must come from the variables you retrieved, not hardcoded strings.
"""

    try:
        print(f"--- Agent Tracer Started: {datetime.now()} ---")
        print(f"Project: {PROJECT_NAME}")
        print(f"CSV: {CSV_FILE}")
        print(f"Codebase: {CODEBASE_PATH}")
        print("=" * 80)
        result = agent.run(task)
        print("\n" + "=" * 80)
        print("Agent Tracer Finished")
        print("=" * 80)
        print(result)
    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


if __name__ == "__main__":
    main()
