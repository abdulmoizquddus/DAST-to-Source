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
# STEP 6: Correlate routing + DAST request to find handler file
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

        # Determine likely index file based on common conventions
        # Check routing_files for hints about the project's file extensions
        common_index_files = ["index.php", "index.js", "index.ts", "index.py", "__init__.py", "index.html"]
        expected_handler = f"{endpoint_clean}/index.php"  # Default

        # Try to infer from routing files what extension is used
        if routing_files:
            for rf in routing_files:
                ext = Path(rf).suffix
                if ext in [".php", ".js", ".ts", ".py"]:
                    expected_handler = f"{endpoint_clean}/index{ext}"
                    break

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
  python agent_tracer.py --csv findings.csv --project myapp
  python agent_tracer.py -c ./reports/scan.csv -p webapp-v2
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
    return parser.parse_args()


def main():
    global CSV_FILE, PROJECT_NAME

    args = parse_args()

    # Set global configuration
    CSV_FILE = Path(args.csv).resolve()
    PROJECT_NAME = args.project

    if not CSV_FILE.exists():
        print(f"Error: CSV file not found: {CSV_FILE}")
        sys.exit(1)

    model = BedrockModel()
    agent = CodeAgent(
        tools=[
            read_findings_from_csv,
            extract_dast_request,
            tokenize_endpoint,
            search_ast_with_tokens,
            get_project_metadata,
            identify_handler_file,
        ],
        model=model,
        additional_authorized_imports=["json", "re", "collections"],
        executor_kwargs={"timeout_seconds": 900},
    )

    task = f"""
You are a security code tracer agent. Trace DAST findings to source code.

IMPORTANT: Execute ALL steps in a SINGLE code block. Do not split into multiple steps.

Write ONE code block that does:
1. findings = read_findings_from_csv()
2. finding = findings[0]
3. dast_request = extract_dast_request(finding=finding)
4. tokens = tokenize_endpoint(endpoint=dast_request['endpoint'])
5. ast_result = search_ast_with_tokens(tokens=tokens, project_name='{PROJECT_NAME}')
6. metadata = get_project_metadata(project_name='{PROJECT_NAME}')
7. handler_result = identify_handler_file(dast_request=dast_request, top_files=ast_result['top_files'], routing_metadata=metadata)

Then print the final summary using the ACTUAL data from your variables:

print("===== TRACE RESULT =====")
print(f"Vulnerability: {{finding['observation']}} ({{finding['severity']}})")
print(f"Summary: {{finding['summary']}}")
print(f"Implication: {{finding['implication']}}")
print(f"Recommendation: {{finding['recommendation']}}")
print(f"Endpoint: {{dast_request['endpoint']}}")
print(f"Method: {{dast_request['method']}}")
print(f"Routing Style: {{metadata['routing_style']}}")
print(f"Handler File: {{handler_result['most_likely_file']}}")
print(f"Related Files: {{handler_result.get('related_files', handler_result.get('source_files', 'N/A'))}}")
print(f"Confidence: {{handler_result['confidence_score']}}")
print(f"Reasoning: {{handler_result['reasoning']}}")
print("========================")

final_answer with the trace result.
"""

    try:
        print(f"--- Agent Tracer Started: {datetime.now()} ---")
        print(f"Project: {PROJECT_NAME}")
        print(f"CSV: {CSV_FILE}")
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
