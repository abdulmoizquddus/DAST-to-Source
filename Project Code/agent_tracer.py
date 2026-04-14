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
        # Handle encoding errors for Windows console
        try:
            self.terminal.write(message)
        except UnicodeEncodeError:
            # Replace problematic characters with ASCII equivalents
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
    # Helper function to extract URL from text fields
    def extract_url_from_field(field_content: str) -> dict | None:
        if not field_content:
            return None
        url_match = re.search(r"URL\s*=\s*(https?://[^\s,\n]+)", field_content, re.IGNORECASE)
        if url_match:
            url = url_match.group(1).strip()
            parsed = urlparse(url)
            # Remove fragment (e.g., #/login) from path for cleaner endpoint
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            return {
                "method": "GET",  # Default to GET when extracted from URL
                "path": path,
                "endpoint": parsed.path or "/",
                "host": parsed.netloc,
                "referer": "",
                "query_params": dict(parse_qsl(parsed.query)),
                "raw_request": field_content[:500],
            }
        return None

    # Try Comment field first (usually contains full HTTP request)
    raw_request = finding.get("comment", "") or finding.get("instance_details", "")

    method = ""
    path = ""
    headers = {}

    if raw_request.strip():
        # Parse HTTP request line
        lines = [line.strip() for line in raw_request.splitlines() if line.strip()]

        if lines:
            # Scan lines to find the HTTP request line (may not be first line)
            # e.g., "Request:" header line may come before "GET /path HTTP/1.1"
            for i, line in enumerate(lines):
                request_match = re.match(
                    r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s]+)\s+HTTP/\d(?:\.\d)?$",
                    line,
                    re.IGNORECASE,
                )
                if request_match:
                    method = request_match.group(1).upper()
                    path = request_match.group(2)
                    # Parse headers from remaining lines
                    for header_line in lines[i + 1:]:
                        if ":" in header_line:
                            key, value = header_line.split(":", 1)
                            headers[key.strip().lower()] = value.strip()
                    break

    # If HTTP request parsing failed (no method/path), try fallback methods
    if not method or not path:
        # Try metadata field first (more reliable for some DAST tools)
        metadata = finding.get("metadata", "")
        result = extract_url_from_field(metadata)
        if result:
            return result

        # Try comment field for URL extraction
        result = extract_url_from_field(raw_request)
        if result:
            return result

        # Try summary field as last resort
        summary = finding.get("summary", "")
        result = extract_url_from_field(summary)
        if result:
            return result

        # Nothing worked
        return {
            "error": "No DAST request found in finding",
            "method": "",
            "path": "",
            "endpoint": "/",
            "host": "",
            "referer": "",
            "query_params": {},
            "raw_request": raw_request[:500] if raw_request else "",
        }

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
# STEP 9: Generic Route Matcher - Find handler from routing file
# =============================================================================
@tool
def find_route_handler(
    routing_file_content: str,
    target_endpoint: str,
    target_method: str,
) -> dict:
    """
    Find which handler processes a specific endpoint by analyzing routing file content.
    Works with Express, Flask, Django, Laravel, Spring, FastAPI, and other frameworks.

    Args:
        routing_file_content (str): Content of the routing file.
        target_endpoint (str): The endpoint to find (e.g., '/rest/products/6/reviews').
        target_method (str): HTTP method (GET, POST, PUT, DELETE, PATCH).

    Returns:
        dict: Matched route with handler info, or error if not found.
    """
    method_lower = target_method.lower()
    method_upper = target_method.upper()

    # Normalize endpoint - remove trailing slash, numeric IDs become wildcards for matching
    endpoint_normalized = re.sub(r"/\d+", "/[^/]+", target_endpoint.rstrip("/"))
    endpoint_pattern = f"^{re.escape(endpoint_normalized).replace(re.escape('[^/]+'), '[^/]+')}/?$"

    # Common route definition patterns across frameworks
    route_patterns = [
        # Express/Koa: app.put('/path', handler) - ONLY match the target method
        rf"(?:app|router)\.({method_lower})\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*([^)]+)\)",
        # Flask/FastAPI: @app.route('/path', methods=['GET']) or @app.get('/path')
        rf"@(?:app|router)\.(?:route\s*\(\s*['\"`]([^'\"`]+)['\"`][^)]*methods\s*=\s*\[[^\]]*['\"`]{method_upper}['\"`]|{method_lower}\s*\(\s*['\"`]([^'\"`]+)['\"`])",
        # Django: path('route/', view_func) or re_path(r'^route/$', view_func)
        rf"(?:path|re_path)\s*\(\s*['\"`r]*([^'\"`]+)['\"`]\s*,\s*([^,\)]+)",
        # Laravel: Route::get('/path', [Controller::class, 'method'])
        rf"Route::{method_lower}\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*([^\)]+)\)",
        # Spring: @GetMapping("/path") or @RequestMapping(value="/path", method=GET)
        rf"@(?:{method_upper.capitalize()}Mapping|RequestMapping)\s*\(\s*(?:value\s*=\s*)?['\"`]([^'\"`]+)['\"`]",
        # Generic pattern: method and path in quotes
        rf"['\"`]({method_lower}|{method_upper})['\"`]\s*[,:]\s*['\"`]([^'\"`]+)['\"`]",
    ]

    matches = []
    lines = routing_file_content.split("\n")

    for line_num, line in enumerate(lines, 1):
        for pattern in route_patterns:
            for match in re.finditer(pattern, line, re.IGNORECASE):
                groups = [g for g in match.groups() if g]

                # Find the path in matched groups
                for group in groups:
                    # Skip if this is just the method name
                    if group.lower() in ["get", "post", "put", "delete", "patch", "use"]:
                        continue

                    # Convert route params to regex: :id, {id}, <id>, <int:id> -> [^/]+
                    normalized = re.sub(r"[:{<][\w:]+[}>]?", "[^/]+", group)
                    normalized = normalized.rstrip("/")

                    # Check if this route matches our target endpoint
                    route_regex = f"^{re.escape(normalized).replace(re.escape('[^/]+'), '[^/]+')}/?$"
                    if re.match(route_regex, target_endpoint.rstrip("/"), re.IGNORECASE):
                        matches.append({
                            "line_number": line_num,
                            "route_pattern": group,
                            "full_line": line.strip(),
                            "matched_text": match.group(0),
                        })

    if not matches:
        return {
            "error": f"No route found for {target_method} {target_endpoint}",
            "suggestion": "Try searching the routing file manually for keywords from the endpoint",
        }

    # Return best match (most specific/longest pattern)
    best = max(matches, key=lambda x: len(x["route_pattern"]))

    # Try to extract handler name from the line
    handler_patterns = [
        r"[,\s](\w+)\s*\(\s*\)\s*\)?$",  # handler() at end
        r"[,\s](\w+)\s*\)?$",  # handler at end
        r"['\"`](\w+)['\"`]\s*\]",  # ['method'] in array
        r"::\s*(\w+)",  # Class::method
        r"(\w+)\.as_view",  # ViewClass.as_view
    ]

    for hp in handler_patterns:
        hm = re.search(hp, best["full_line"])
        if hm:
            best["handler_name"] = hm.group(1)
            break
    else:
        best["handler_name"] = "unknown"

    return best


# =============================================================================
# STEP 10: Locate Handler File - Trace import to find handler definition
# =============================================================================
@tool
def locate_handler_file(
    routing_file_content: str,
    handler_name: str,
    project_name: str = "",
) -> dict:
    """
    Find the file where a handler function/class is defined by analyzing imports.
    Works across languages by detecting import/require/include patterns.

    Args:
        routing_file_content (str): Content of the routing file with imports.
        handler_name (str): Name of the handler function/class to find.
        project_name (str): Optional project name for AST database search fallback.

    Returns:
        dict: Handler file path and import details.
    """
    # Common import patterns across languages
    import_patterns = [
        # JS/TS: import { handler } from './path' or import handler from './path'
        rf"import\s*(?:\{{\s*[^}}]*\b{handler_name}\b[^}}]*\}}|{handler_name})\s*from\s*['\"]([^'\"]+)['\"]",
        # JS/TS: const { handler } = require('./path')
        rf"(?:const|let|var)\s*\{{\s*[^}}]*\b{handler_name}\b[^}}]*\}}\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]",
        # Python: from path import handler
        rf"from\s+([^\s]+)\s+import\s+(?:[^#\n]*\b{handler_name}\b)",
        # Python: import path (then handler is path.handler)
        rf"import\s+([^\s]+)\s+as\s+{handler_name}",
        # PHP: use Path\To\Handler
        rf"use\s+([^\s;]+\\{handler_name})",
        # PHP: require/include
        rf"(?:require|include)(?:_once)?\s*\(?\s*['\"]([^'\"]+)['\"]",
        # Ruby: require_relative 'path'
        rf"require(?:_relative)?\s+['\"]([^'\"]+)['\"]",
        # Go: import "path/to/package"
        rf'import\s+[\'"]([^"\']+/{handler_name.lower()})[\'"]',
    ]

    for pattern in import_patterns:
        match = re.search(pattern, routing_file_content, re.IGNORECASE | re.MULTILINE)
        if match:
            import_path = match.group(1)
            # Normalize the import path to a file path
            probable_file = import_path.lstrip("./")
            # Add common extensions if missing
            if not any(probable_file.endswith(ext) for ext in [".ts", ".js", ".py", ".php", ".rb", ".go", ".java"]):
                probable_file = probable_file  # Keep as-is, caller should try extensions
            return {
                "handler_name": handler_name,
                "import_path": import_path,
                "import_statement": match.group(0),
                "probable_file": probable_file,
            }

    # Fallback: search AST database if available
    if project_name and QUERY_SCRIPT.exists():
        cmd = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "search", handler_name]
        cmd.append(project_name)
        result = subprocess.run(
            cmd, cwd=str(DB_DIR), capture_output=True, text=True, encoding="utf-8"
        )
        output = (result.stdout + "\n" + result.stderr).strip()

        # Parse AST results
        for line in output.splitlines():
            match = re.match(
                r"^\|\s*([^|]+)\|\s*([^|]+)\|\s*(\d+)\s*\|\s*([^|]+)\|", line
            )
            if match:
                proj, file, line_num, ntype = [m.strip() for m in match.groups()]
                if file.lower() != "file":
                    return {
                        "handler_name": handler_name,
                        "import_path": "found via AST database",
                        "probable_file": file,
                        "line": int(line_num),
                        "source": "ast_database",
                    }

    return {
        "error": f"Could not locate import for handler '{handler_name}'",
        "handler_name": handler_name,
        "suggestion": "Search codebase for function/class definition manually using find_definition()",
    }


# =============================================================================
# STEP 11: Verify Handler Relevance - Confirm handler matches endpoint
# =============================================================================
@tool
def verify_handler_relevance(
    file_content: str,
    endpoint: str,
    vulnerability_type: str = "",
) -> dict:
    """
    Verify that a handler file contains code relevant to the endpoint and vulnerability.
    Use this to confirm you have found the correct handler before outputting results.

    Args:
        file_content (str): Content of the suspected handler file.
        endpoint (str): The endpoint path (used to extract keywords).
        vulnerability_type (str): Type of vulnerability (e.g., 'XSS', 'SQL Injection').

    Returns:
        dict: Verification result with relevance score and evidence.
    """
    # Extract keywords from endpoint (skip common words and numbers)
    endpoint_keywords = [
        seg.lower()
        for seg in re.split(r"[/_\-]+", endpoint)
        if seg and not seg.isdigit() and len(seg) > 2 and seg.lower() not in ["api", "rest", "v1", "v2"]
    ]

    content_lower = file_content.lower()

    # Check for endpoint keywords
    found_keywords = [kw for kw in endpoint_keywords if kw in content_lower]

    # Check for vulnerability-related patterns
    vuln_patterns = {
        "xss": [
            r"innerhtml",
            r"\.html\s*\(",
            r"document\.write",
            r"v-html",
            r"dangerouslysetinnerhtml",
            r"sanitize",
            r"escape",
            r"\.send\s*\(",
            r"\.json\s*\(",
            r"res\.\w+\s*\(",
        ],
        "sql": [
            r"query\s*\(",
            r"execute\s*\(",
            r"SELECT\s+",
            r"INSERT\s+",
            r"UPDATE\s+",
            r"DELETE\s+",
            r"\$\{.*\}",
            r"rawQuery",
        ],
        "injection": [
            r"exec\s*\(",
            r"eval\s*\(",
            r"system\s*\(",
            r"subprocess",
            r"shell_exec",
            r"child_process",
        ],
        "auth": [
            r"password",
            r"token",
            r"session",
            r"login",
            r"authenticate",
            r"credential",
        ],
        "stored": [
            r"save\s*\(",
            r"create\s*\(",
            r"insert",
            r"update",
            r"\.put\s*\(",
            r"\.post\s*\(",
            r"database",
            r"mongodb",
            r"mongoose",
        ],
    }

    found_vuln_patterns = []
    if vulnerability_type:
        vuln_lower = vulnerability_type.lower()
        for key, patterns in vuln_patterns.items():
            if key in vuln_lower or vuln_lower in key:
                for pattern in patterns:
                    if re.search(pattern, file_content, re.IGNORECASE):
                        found_vuln_patterns.append(pattern)
        # Also check for "stored" if vulnerability mentions it
        if "stored" in vuln_lower:
            for pattern in vuln_patterns["stored"]:
                if re.search(pattern, file_content, re.IGNORECASE):
                    if pattern not in found_vuln_patterns:
                        found_vuln_patterns.append(pattern)

    # Calculate relevance score
    keyword_score = len(found_keywords) / max(len(endpoint_keywords), 1)
    vuln_score = min(len(found_vuln_patterns) * 0.15, 0.5)
    relevance_score = (keyword_score * 0.5) + vuln_score

    return {
        "is_relevant": relevance_score > 0.2 or len(found_keywords) > 0,
        "relevance_score": round(relevance_score, 2),
        "endpoint_keywords_found": found_keywords,
        "endpoint_keywords_missing": [kw for kw in endpoint_keywords if kw not in found_keywords],
        "vulnerability_patterns_found": found_vuln_patterns,
        "recommendation": (
            "Handler appears relevant - proceed with analysis"
            if relevance_score > 0.2 or len(found_keywords) > 0
            else "WARNING: This may not be the correct handler file - verify manually"
        ),
    }


# =============================================================================
# STEP 12: Combined Trace - Find route AND locate handler file in one call
# =============================================================================
@tool
def trace_endpoint_to_handler(
    routing_file_content: str,
    target_endpoint: str,
    target_method: str,
    project_name: str = "",
) -> dict:
    """
    RECOMMENDED: Trace an endpoint to its handler file in ONE call.
    This combines find_route_handler + locate_handler_file automatically.
    Use this instead of calling them separately to avoid errors.

    Args:
        routing_file_content (str): Content of the routing file (e.g., server.ts).
        target_endpoint (str): The endpoint to trace (e.g., '/rest/products/6/reviews').
        target_method (str): HTTP method (GET, POST, PUT, DELETE, PATCH).
        project_name (str): Project name for AST database fallback.

    Returns:
        dict: Complete trace with route_pattern, handler_name, and handler_file.
    """
    method_lower = target_method.lower()
    method_upper = target_method.upper()

    # === STEP 1: Find the route ===
    route_patterns = [
        # Express/Koa: app.put('/path', handler) - ONLY match the target method
        rf"(?:app|router)\.({method_lower})\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*([^)]+)\)",
        # Flask/FastAPI
        rf"@(?:app|router)\.(?:route\s*\(\s*['\"`]([^'\"`]+)['\"`][^)]*methods\s*=\s*\[[^\]]*['\"`]{method_upper}['\"`]|{method_lower}\s*\(\s*['\"`]([^'\"`]+)['\"`])",
        # Django
        rf"(?:path|re_path)\s*\(\s*['\"`r]*([^'\"`]+)['\"`]\s*,\s*([^,\)]+)",
        # Laravel
        rf"Route::{method_lower}\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*([^\)]+)\)",
        # Spring
        rf"@(?:{method_upper.capitalize()}Mapping|RequestMapping)\s*\(\s*(?:value\s*=\s*)?['\"`]([^'\"`]+)['\"`]",
    ]

    matches = []
    lines = routing_file_content.split("\n")

    for line_num, line in enumerate(lines, 1):
        for pattern in route_patterns:
            for match in re.finditer(pattern, line, re.IGNORECASE):
                groups = [g for g in match.groups() if g]
                for group in groups:
                    if group.lower() in ["get", "post", "put", "delete", "patch", "use"]:
                        continue
                    # Convert route params to regex
                    normalized = re.sub(r"[:{<][\w:]+[}>]?", "[^/]+", group)
                    normalized = normalized.rstrip("/")
                    route_regex = f"^{re.escape(normalized).replace(re.escape('[^/]+'), '[^/]+')}/?$"
                    endpoint_clean = re.sub(r"/\d+", "/[^/]+", target_endpoint.rstrip("/"))
                    if re.match(route_regex, target_endpoint.rstrip("/"), re.IGNORECASE):
                        matches.append({
                            "line_number": line_num,
                            "route_pattern": group,
                            "full_line": line.strip(),
                        })

    if not matches:
        return {
            "error": f"No route found for {target_method} {target_endpoint}",
            "suggestion": "Check if the routing file contains this endpoint",
        }

    # Best match by longest pattern
    best = max(matches, key=lambda x: len(x["route_pattern"]))

    # Extract handler name
    handler_name = "unknown"
    handler_patterns = [
        r"[,\s](\w+)\s*\(\s*\)\s*\)?$",
        r"[,\s](\w+)\s*\)?$",
        r"['\"`](\w+)['\"`]\s*\]",
        r"::\s*(\w+)",
        r"(\w+)\.as_view",
    ]
    for hp in handler_patterns:
        hm = re.search(hp, best["full_line"])
        if hm:
            handler_name = hm.group(1)
            break

    # === STEP 2: Locate the handler file ===
    import_patterns = [
        # JS/TS: import { handler } from './path'
        rf"import\s*(?:\{{\s*[^}}]*\b{handler_name}\b[^}}]*\}}|{handler_name})\s*from\s*['\"]([^'\"]+)['\"]",
        # JS/TS: const { handler } = require('./path')
        rf"(?:const|let|var)\s*\{{\s*[^}}]*\b{handler_name}\b[^}}]*\}}\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]",
        # Python: from path import handler
        rf"from\s+([^\s]+)\s+import\s+(?:[^#\n]*\b{handler_name}\b)",
        # PHP: use Path\To\Handler
        rf"use\s+([^\s;]+\\{handler_name})",
    ]

    handler_file = None
    import_statement = None
    for pattern in import_patterns:
        match = re.search(pattern, routing_file_content, re.IGNORECASE | re.MULTILINE)
        if match:
            import_path = match.group(1)
            handler_file = import_path.lstrip("./")
            import_statement = match.group(0)
            break

    # Fallback: AST database search
    if not handler_file and project_name and QUERY_SCRIPT.exists():
        cmd = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "search", handler_name, project_name]
        result = subprocess.run(cmd, cwd=str(DB_DIR), capture_output=True, text=True, encoding="utf-8")
        output = (result.stdout + "\n" + result.stderr).strip()
        for line in output.splitlines():
            m = re.match(r"^\|\s*([^|]+)\|\s*([^|]+)\|\s*(\d+)\s*\|", line)
            if m:
                file = m.group(2).strip()
                if file.lower() != "file":
                    handler_file = file
                    break

    if not handler_file:
        return {
            "error": f"Found route but could not locate handler file for '{handler_name}'",
            "route_pattern": best["route_pattern"],
            "handler_name": handler_name,
            "line_number": best["line_number"],
            "full_line": best["full_line"],
            "suggestion": f"Try reading routes/{handler_name}.ts or routes/{handler_name}.js",
        }

    # === STEP 3: Read the handler file ===
    handler_content = None
    handler_path_used = None

    # Try multiple path variations
    path_variations = [
        handler_file,
        f"{handler_file}.ts",
        f"{handler_file}.js",
        f"routes/{handler_name}.ts",
        f"routes/{handler_name}.js",
    ]

    for path_variant in path_variations:
        full_path = CODEBASE_PATH / path_variant
        if full_path.exists():
            try:
                handler_content = full_path.read_text(encoding="utf-8")
                handler_path_used = path_variant
                break
            except Exception:
                continue

    if not handler_content:
        return {
            "route_pattern": best["route_pattern"],
            "handler_name": handler_name,
            "handler_file": handler_file,
            "line_number": best["line_number"],
            "full_line": best["full_line"],
            "import_statement": import_statement,
            "error": f"Could not read handler file. Tried: {path_variations}",
        }

    # === STEP 4: Verify handler relevance ===
    endpoint_tokens = [t.lower() for t in re.split(r"[/_\-\.]", target_endpoint) if t and len(t) > 2 and not t.isdigit()]
    content_lower = handler_content.lower()
    found_keywords = [t for t in endpoint_tokens if t in content_lower]
    missing_keywords = [t for t in endpoint_tokens if t not in content_lower]

    # Vulnerability patterns
    vuln_patterns = [
        r"innerHTML",
        r"document\.write",
        r"\.html\s*\(",
        r"dangerouslySetInnerHTML",
        r"v-html",
        r"\$\{.*\}",
        r"template\s*literal",
        r"\.json\s*\(",
        r"res\.\w+\s*\(",
        r"render\s*\(",
    ]
    patterns_found = [p for p in vuln_patterns if re.search(p, handler_content, re.IGNORECASE)]

    is_relevant = len(found_keywords) >= 1 or len(patterns_found) >= 2
    relevance_score = min(1.0, (len(found_keywords) / max(1, len(endpoint_tokens))) * 0.5 + len(patterns_found) * 0.1)

    return {
        "route_pattern": best["route_pattern"],
        "handler_name": handler_name,
        "handler_file": handler_path_used,
        "line_number": best["line_number"],
        "full_line": best["full_line"],
        "import_statement": import_statement,
        "handler_content": handler_content,
        "verification": {
            "is_relevant": is_relevant,
            "relevance_score": round(relevance_score, 2),
            "endpoint_keywords_found": found_keywords,
            "endpoint_keywords_missing": missing_keywords,
            "vulnerability_patterns_found": patterns_found,
        }
    }


# =============================================================================
# STEP 13: Locate Vulnerability in Handler Code
# =============================================================================
@tool
def locate_vulnerability_in_code(
    handler_content: str,
    handler_file: str,
    vulnerability_type: str,
    finding_summary: str,
    finding_implication: str,
    finding_recommendation: str,
) -> dict:
    """
    Analyze handler code to locate the exact lines where the vulnerability exists.
    Uses the finding details (summary, implication, recommendation) to understand
    what weakness to look for in the code.

    Args:
        handler_content (str): The source code of the handler file.
        handler_file (str): Path to the handler file (for reference).
        vulnerability_type (str): Type of vulnerability (e.g., 'Stored XSS', 'SQL Injection').
        finding_summary (str): Summary of the finding from DAST report.
        finding_implication (str): Implication/impact of the vulnerability.
        finding_recommendation (str): Recommended fix from DAST report.

    Returns:
        dict: Analysis result with vulnerable code locations and explanation.
    """
    lines = handler_content.split("\n")
    vulnerable_lines = []
    analysis_notes = []

    # Normalize vulnerability type for pattern matching
    vuln_lower = vulnerability_type.lower()

    # === Define vulnerability-specific patterns ===

    # XSS patterns - user input rendered without sanitization
    xss_sink_patterns = [
        (r"innerHTML\s*=", "innerHTML assignment - renders HTML directly"),
        (r"document\.write\s*\(", "document.write - renders content directly"),
        (r"\.html\s*\(", "jQuery .html() - renders HTML directly"),
        (r"dangerouslySetInnerHTML", "React dangerouslySetInnerHTML - bypasses sanitization"),
        (r"v-html", "Vue v-html directive - renders raw HTML"),
        (r"render\s*\([^)]*\)", "render function - may output unsanitized content"),
        (r"\{\{\s*\w+\s*\}\}", "template interpolation - may render user input"),
    ]

    # Stored XSS patterns - user input stored without sanitization
    stored_xss_patterns = [
        (r"\.insert\s*\(", "database insert - storing user input"),
        (r"\.save\s*\(", "database save - storing user input"),
        (r"\.create\s*\(", "database create - storing user input"),
        (r"\.update\s*\(", "database update - storing user input"),
        (r"\.push\s*\(", "array push - storing user input"),
        (r"\.set\s*\(", "set operation - storing user input"),
        (r"\.write\s*\(", "write operation - storing user input"),
    ]

    # SQL Injection patterns
    sqli_patterns = [
        (r"[\"\'].*\$\{.*\}.*[\"\']", "template literal in SQL - injectable"),
        (r"[\"\'].*\+.*[\"\']", "string concatenation in SQL - injectable"),
        (r"\.query\s*\([^)]*[\"\'].*\+", "raw SQL query with concatenation"),
        (r"\.execute\s*\([^)]*[\"\'].*\+", "SQL execute with concatenation"),
        (r"\.raw\s*\(", "raw SQL query - potential injection"),
        (r"f[\"\'].*SELECT|INSERT|UPDATE|DELETE", "f-string SQL query"),
    ]

    # Command Injection patterns
    cmdi_patterns = [
        (r"exec\s*\(", "exec - command execution"),
        (r"spawn\s*\(", "spawn - command execution"),
        (r"system\s*\(", "system - command execution"),
        (r"popen\s*\(", "popen - command execution"),
        (r"subprocess\.", "subprocess - command execution"),
        (r"child_process\.", "child_process - command execution"),
        (r"shell\s*=\s*True", "shell=True - command injection risk"),
        (r"shell_exec\s*\(", "shell_exec - PHP command execution"),
        (r"passthru\s*\(", "passthru - PHP command execution"),
    ]

    # Path Traversal patterns
    path_traversal_patterns = [
        (r"\.readFile\s*\(", "readFile - file access"),
        (r"\.readFileSync\s*\(", "readFileSync - file access"),
        (r"open\s*\(", "open - file access"),
        (r"\.join\s*\([^)]*req\.", "path.join with user input"),
        (r"\.resolve\s*\([^)]*req\.", "path.resolve with user input"),
        (r"include\s*\(", "include - PHP file inclusion"),
        (r"require\s*\(", "require - PHP file inclusion"),
        (r"include_once\s*\(", "include_once - PHP file inclusion"),
        (r"require_once\s*\(", "require_once - PHP file inclusion"),
        (r"file_get_contents\s*\(", "file_get_contents - PHP file read"),
        (r"fopen\s*\(", "fopen - PHP file open"),
    ]

    # CSRF patterns - forms without CSRF tokens
    csrf_patterns = [
        (r"<form[^>]*>", "HTML form - check for CSRF token"),
        (r"\$_GET\[", "GET parameter used - state-changing via GET is CSRF risk"),
        (r"password", "password field - sensitive action needs CSRF protection"),
        (r"mysqli_query\s*\(", "database query - state-changing action needs CSRF"),
        (r"mysql_query\s*\(", "database query - state-changing action needs CSRF"),
        (r"UPDATE\s+", "SQL UPDATE - state-changing needs CSRF protection"),
        (r"INSERT\s+", "SQL INSERT - state-changing needs CSRF protection"),
        (r"DELETE\s+", "SQL DELETE - state-changing needs CSRF protection"),
    ]

    # CSRF token patterns (to check if protection exists)
    csrf_token_patterns = [
        r"csrf_token", r"csrfToken", r"_token", r"anti_csrf",
        r"checkToken", r"verify.*token", r"validateToken",
    ]

    # User input source patterns (common across vulnerabilities)
    user_input_patterns = [
        (r"req\.body\.\w+", "request body parameter"),
        (r"req\.params\.\w+", "URL parameter"),
        (r"req\.query\.\w+", "query string parameter"),
        (r"req\.headers\[", "request header"),
        (r"request\.form\[", "form data (Flask)"),
        (r"request\.args\.", "query args (Flask)"),
        (r"\$_GET\[", "GET parameter (PHP)"),
        (r"\$_POST\[", "POST parameter (PHP)"),
        (r"\$_REQUEST\[", "REQUEST parameter (PHP)"),
        (r"params\[", "params access"),
    ]

    # Select patterns based on vulnerability type
    sink_patterns = []
    is_csrf_check = False
    if "xss" in vuln_lower:
        if "stored" in vuln_lower:
            sink_patterns = stored_xss_patterns + xss_sink_patterns
            analysis_notes.append("Looking for: data storage without sanitization (Stored XSS)")
        else:
            sink_patterns = xss_sink_patterns
            analysis_notes.append("Looking for: output rendering without sanitization (Reflected XSS)")
    elif "sql" in vuln_lower or ("injection" in vuln_lower and "sql" in finding_summary.lower()):
        sink_patterns = sqli_patterns
        analysis_notes.append("Looking for: SQL queries with user input concatenation")
    elif "csrf" in vuln_lower or "cross site request" in vuln_lower or "forgery" in vuln_lower:
        # CSRF check - must be before command injection check because "os" appears in "cross"
        sink_patterns = csrf_patterns
        is_csrf_check = True
        analysis_notes.append("Looking for: forms/actions without CSRF token protection")
    elif "command" in vuln_lower or "os command" in vuln_lower or "exec" in vuln_lower or "rce" in vuln_lower:
        sink_patterns = cmdi_patterns
        analysis_notes.append("Looking for: command execution with user input")
    elif "path" in vuln_lower or "traversal" in vuln_lower or "lfi" in vuln_lower or "file inclusion" in vuln_lower:
        sink_patterns = path_traversal_patterns
        analysis_notes.append("Looking for: file operations with user input")
    else:
        # Generic - use all patterns
        sink_patterns = stored_xss_patterns + xss_sink_patterns + sqli_patterns + csrf_patterns
        analysis_notes.append("Using generic vulnerability patterns")

    # Extract keywords from finding details to guide search
    finding_keywords = set()
    for text in [finding_summary, finding_implication, finding_recommendation]:
        words = re.findall(r'\b\w+\b', text.lower())
        for word in words:
            if len(word) > 3 and word not in ['the', 'and', 'for', 'this', 'that', 'with', 'from', 'will', 'when', 'user', 'input']:
                finding_keywords.add(word)

    analysis_notes.append(f"Keywords from finding: {list(finding_keywords)[:10]}")

    # === Scan code for vulnerabilities ===

    # First, find all user input sources
    user_input_lines = []
    for line_num, line in enumerate(lines, 1):
        for pattern, desc in user_input_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                # Extract the variable/field name
                match = re.search(pattern, line)
                if match:
                    user_input_lines.append({
                        "line_number": line_num,
                        "code": line.strip(),
                        "input_type": desc,
                        "match": match.group(0),
                    })

    # Then, find sink patterns (where data is stored/rendered)
    sink_lines = []
    for line_num, line in enumerate(lines, 1):
        for pattern, desc in sink_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                sink_lines.append({
                    "line_number": line_num,
                    "code": line.strip(),
                    "sink_type": desc,
                })

    # === Identify vulnerable code paths ===
    # A vulnerability exists when user input flows to a sink without sanitization

    for sink in sink_lines:
        sink_line = sink["line_number"]
        sink_code = sink["code"]

        # Check if any user input is used in or near this sink
        for user_input in user_input_lines:
            input_var = user_input["match"]
            # Check if the input variable appears in the sink line or nearby context
            context_start = max(0, sink_line - 5)
            context_end = min(len(lines), sink_line + 2)
            context = "\n".join(lines[context_start:context_end])

            if input_var in context or any(part in sink_code for part in input_var.split(".")):
                # Found a potential vulnerability
                vulnerable_lines.append({
                    "line_number": sink_line,
                    "code": sink_code,
                    "vulnerability_type": vulnerability_type,
                    "sink_type": sink["sink_type"],
                    "user_input": user_input["match"],
                    "user_input_line": user_input["line_number"],
                    "explanation": f"User input '{user_input['match']}' flows to {sink['sink_type']} without sanitization",
                    "context": {
                        "before": lines[max(0, sink_line - 3):sink_line - 1],
                        "vulnerable_line": lines[sink_line - 1] if sink_line <= len(lines) else "",
                        "after": lines[sink_line:min(len(lines), sink_line + 2)],
                    }
                })

    # If no direct flow found, report sinks as potential vulnerabilities
    if not vulnerable_lines and sink_lines:
        for sink in sink_lines:
            vulnerable_lines.append({
                "line_number": sink["line_number"],
                "code": sink["code"],
                "vulnerability_type": vulnerability_type,
                "sink_type": sink["sink_type"],
                "user_input": "unknown - manual review needed",
                "explanation": f"Potential {vulnerability_type} sink found: {sink['sink_type']}",
                "context": {
                    "before": lines[max(0, sink["line_number"] - 3):sink["line_number"] - 1],
                    "vulnerable_line": lines[sink["line_number"] - 1] if sink["line_number"] <= len(lines) else "",
                    "after": lines[sink["line_number"]:min(len(lines), sink["line_number"] + 2)],
                }
            })

    # Check for missing sanitization patterns
    sanitization_patterns = [
        r"escape", r"sanitize", r"encode", r"htmlspecialchars", r"strip_tags",
        r"DOMPurify", r"xss", r"validator", r"clean", r"purify",
    ]
    has_sanitization = any(re.search(p, handler_content, re.IGNORECASE) for p in sanitization_patterns)

    # For CSRF, check if CSRF token protection exists
    has_csrf_protection = False
    if is_csrf_check:
        has_csrf_protection = any(re.search(p, handler_content, re.IGNORECASE) for p in csrf_token_patterns)
        if not has_csrf_protection:
            analysis_notes.append("WARNING: No CSRF token protection detected")
            # For CSRF, if we found state-changing operations without tokens, those are vulnerabilities
            if not vulnerable_lines and sink_lines:
                for sink in sink_lines:
                    vulnerable_lines.append({
                        "line_number": sink["line_number"],
                        "code": sink["code"],
                        "vulnerability_type": vulnerability_type,
                        "sink_type": sink["sink_type"],
                        "user_input": "form submission without CSRF token",
                        "explanation": f"State-changing operation without CSRF protection: {sink['sink_type']}",
                        "context": {
                            "before": lines[max(0, sink["line_number"] - 3):sink["line_number"] - 1],
                            "vulnerable_line": lines[sink["line_number"] - 1] if sink["line_number"] <= len(lines) else "",
                            "after": lines[sink["line_number"]:min(len(lines), sink["line_number"] + 2)],
                        }
                    })
        else:
            analysis_notes.append("CSRF token protection detected in code")

    if not has_sanitization and not is_csrf_check:
        analysis_notes.append("WARNING: No sanitization functions detected in handler")

    # Sort vulnerable lines by line number if any found
    if vulnerable_lines:
        vulnerable_lines.sort(key=lambda x: x["line_number"])

    # Build consistent result structure (always include same keys)
    primary_line = vulnerable_lines[0]["line_number"] if vulnerable_lines else None
    primary_code = vulnerable_lines[0]["code"] if vulnerable_lines else None
    first_vuln = vulnerable_lines[0] if vulnerable_lines else None

    result = {
        "handler_file": handler_file,
        "vulnerability_type": vulnerability_type,
        "vulnerable_locations": vulnerable_lines,
        "total_vulnerabilities_found": len(vulnerable_lines),
        "user_inputs_found": user_input_lines,
        "has_sanitization": has_sanitization if not is_csrf_check else has_csrf_protection,
        "analysis_notes": analysis_notes,
        "recommendation": finding_recommendation,
        "primary_vulnerable_line": primary_line,
        "primary_vulnerable_code": primary_code,
    }

    # Add optional fields only when vulnerabilities found
    if not vulnerable_lines:
        result["analysis_notes"].append("No clear vulnerability pattern found - manual review recommended")
        result["suggestion"] = "The vulnerability may be in how the data is rendered/displayed rather than stored"

    return result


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
            find_route_handler,
            locate_handler_file,
            verify_handler_relevance,
            trace_endpoint_to_handler,
        ],
        model=model,
        additional_authorized_imports=["json", "re", "collections"],
        executor_kwargs={"timeout_seconds": 900},
    )

    task = f"""
You are a security code tracer agent. Your goal is to trace DAST findings to the exact source code that handles the vulnerable endpoint.

PROJECT: '{PROJECT_NAME}'
TASK: Trace the first DAST finding to its handler file.

=== AVAILABLE TOOLS ===
- read_findings_from_csv(): Get security findings from CSV
- extract_dast_request(finding): Extract HTTP request details from a finding
- get_project_metadata(project_name): Get routing style and routing files
- read_source_file(file_path, max_lines=500): Read source code from codebase. Use max_lines=2000 for routing files!
- trace_endpoint_to_handler(...): COMBINED tool - finds route, locates handler, reads it, verifies. Returns handler_content for you to analyze.
- find_route_handler, locate_handler_file, verify_handler_relevance: Individual tools (use trace_endpoint_to_handler instead)
- find_definition(name, project_name): Search AST database for definitions
- tokenize_endpoint(endpoint): Break endpoint into tokens (for fallback search)
- search_ast_with_tokens(tokens, project_name): Search AST database
- identify_handler_file(...): Fallback heuristic matching

NOTE: To locate the vulnerability in the handler code, YOU must analyze the code logically (STEP 5).
The handler code is in trace_result['handler_content']. Use your understanding of the vulnerability
type and the code to identify the exact vulnerable lines.

=== CRITICAL RULES ===
1. You MUST use ACTUAL data from the CSV finding - NEVER hardcode values
2. You MUST actually trace through routing files - NEVER guess handler files
3. You MUST verify the handler file exists and is relevant before outputting
4. If read_source_file() returns an error, the path is WRONG - find the correct one
5. NEVER output a handler file that you haven't successfully read and verified
6. ALWAYS use variables: endpoint, method, vulnerability - NEVER type literal endpoint strings like '/rest/products/search'
7. The endpoint variable contains the ACTUAL path from the finding - USE IT in find_route_handler()

=== DATA STRUCTURES ===
Finding keys: 'index', 'application', 'observation' (vulnerability name), 'severity', 'summary', 'implication', 'recommendation', 'metadata', 'comment', 'instance_details'
DAST request keys: 'method', 'path', 'endpoint', 'host', 'referer', 'query_params', 'raw_request'
Project metadata keys: 'project_name', 'routing_style', 'routing_files', 'routing_reason', 'routing_evidence'

=== MANDATORY STEPS ===

STEP 1: Extract finding data
- findings = read_findings_from_csv()
- finding = findings[0]
- dast_request = extract_dast_request(finding)
- Store: endpoint = dast_request['endpoint'], method = dast_request['method']
- Store: vulnerability = finding['observation'], severity = finding['severity']

STEP 2: Get project metadata
- metadata = get_project_metadata(project_name='{PROJECT_NAME}')
- Store: routing_style = metadata['routing_style']
- Note the routing_files list

STEP 3: Find the handler - APPROACH DEPENDS ON ROUTING STYLE

=== IF routing_style is "Convention-based" or "Directory-based" ===
The URL path maps DIRECTLY to file system path:
- endpoint '/vulnerabilities/brute/' → file 'vulnerabilities/brute/index.php'
- endpoint '/api/users' → file 'api/users/index.js' or 'api/users.py'

Steps:
3a. Derive file path from endpoint:
    - Strip leading/trailing slashes from endpoint
    - Check routing_files for language hints (.php, .ts, .js, .py)
    - Try: endpoint + '/index.ext' or endpoint + '.ext'

3b. Read the handler file:
    - handler_file = read_source_file(derived_path)
    - If error, try alternative extensions

3c. Verify: verify_handler_relevance(handler_file['content'], endpoint, vulnerability)

=== IF routing_style is "Declarative" or "Imperative" or "Config-based" ===
Routes are defined in config files that map URLs to handlers:
- Express: app.get('/path', handlerFunction)
- Flask: @app.route('/path')
- Django: path('route/', view_func)
- Laravel: Route::get('/path', [Controller::class, 'method'])

Steps:
3a. Read the FULL routing file (use max_lines=2000 to ensure you get all routes):
    - routing_content = read_source_file(metadata['routing_files'][0], max_lines=2000)
    - If error, try other files from routing_files list
    - IMPORTANT: Routing files can be large - always use max_lines=2000

3b. USE THE COMBINED TOOL - trace_endpoint_to_handler (DO NOT call separate tools):
    - trace_result = trace_endpoint_to_handler(routing_content['content'], endpoint, method, '{PROJECT_NAME}')
    - This automatically finds route, locates handler file, reads it, AND verifies in ONE call
    - Returns: route_pattern, handler_name, handler_file, handler_content, verification
    - USE THE VARIABLES endpoint and method - NOT literal strings!

3c. Use the trace_result directly (DO NOT call read_source_file or verify_handler_relevance):
    - handler_content is in trace_result['handler_content']
    - verification is in trace_result['verification']
    - handler_file path is in trace_result['handler_file']
    - Skip to STEP 4 - all data is ready in trace_result!

=== IF routing_style is "Unknown" or other ===
Use token-based search as fallback:

Steps:
3a. Tokenize the endpoint:
    - tokens = tokenize_endpoint(endpoint)

3b. Search AST database:
    - results = search_ast_with_tokens(tokens, '{PROJECT_NAME}')

3c. Try top candidate files:
    - For each file in results['top_files']:
        - handler_file = read_source_file(file)
        - verification = verify_handler_relevance(handler_file['content'], endpoint, vulnerability)
        - If verification['is_relevant']: use this file and break

3d. Fallback heuristic:
    - If no file verified, use identify_handler_file(dast_request, results['top_files'], metadata)

STEP 4: Final verification (for Declarative routing, this is already done in trace_result)
- For Declarative routing: check trace_result['verification']['is_relevant']
- For other routing styles: ensure verify_handler_relevance returned is_relevant=True
- If verification fails, try alternative approaches from other routing style sections

STEP 5: Analyze the handler code to locate the vulnerability (DO THIS YOURSELF - NO TOOL)
You have the handler code in trace_result['handler_content']. Now LOGICALLY analyze it:

5a. Understand what to look for from the finding:
    - Vulnerability type: finding['observation'] (e.g., 'SQL Injection', 'Stored XSS', 'CSRF')
    - What happens: finding['implication'] (explains the impact)
    - How to fix: finding['recommendation'] (hints at what's missing)

5b. Read through the handler code and identify:
    - WHERE does user input enter? (req.body, req.params, $_POST, $_GET, etc.)
    - WHERE does that input get used? (database queries, HTML output, file operations, etc.)
    - IS there proper validation/sanitization between input and use?

5c. For the specific vulnerability type, look for:
    - SQL Injection: User input concatenated into SQL queries without parameterization
    - XSS: User input rendered in HTML without escaping/encoding
    - CSRF: State-changing operations (password change, data modification) without CSRF token
    - Command Injection: User input passed to system/exec commands
    - Path Traversal: User input used in file paths without validation

5d. Identify the EXACT vulnerable line(s):
    - Find the line number where the vulnerability occurs
    - Extract the vulnerable code snippet
    - Explain WHY it's vulnerable (what's missing or wrong)

STEP 6: Output the trace result with vulnerability location

IMPORTANT: All string values in the final_answer MUST be SHORT (one line, under 100 chars).
For longer explanations, use a list of bullet points or split into multiple short strings.
NEVER write multi-line strings - they cause Python syntax errors.

ONLY after successful analysis, call final_answer() with:
{{
    'finding': {{
        'vulnerability': finding['observation'],
        'severity': finding['severity'],
        'application': finding['application']
    }},
    'request': {{
        'method': method,
        'endpoint': endpoint,
        'host': dast_request['host']
    }},
    'trace': {{
        'routing_style': routing_style,
        'routing_file': 'server.ts',
        'handler_file': trace_result['handler_file']
    }},
    'vulnerability_location': {{
        'file': trace_result['handler_file'],
        'line_number': <integer>,
        'vulnerable_code': '<SHORT code snippet, max 80 chars>',
        'user_input': '<SHORT description, max 50 chars>',
        'sink': '<SHORT description, max 50 chars>',
        'why_vulnerable': '<SHORT explanation, max 80 chars>'
    }}
}}

=== FAILURE HANDLING ===
If you cannot trace to a verified handler after trying all alternatives:
- Report what you attempted
- Report where the trace broke down
- Do NOT fabricate handler information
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
