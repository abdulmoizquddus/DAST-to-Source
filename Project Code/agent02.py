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
import psycopg2
from botocore.config import Config
from dotenv import load_dotenv
from smolagents import CodeAgent, tool
from smolagents.models import ChatMessage, Model


BASE_DIR = Path(__file__).resolve().parent
CSV_FILE = BASE_DIR / "dvwa.csv"
DB_DIR = BASE_DIR / "Database"
QUERY_SCRIPT = DB_DIR / "query_ast_database.py"
DB_ENV_PATH = DB_DIR / ".env"

PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"


os.environ["FORCE_COLOR"] = "1"
OUTPUT_DIR = BASE_DIR / "Filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = OUTPUT_DIR / f"agent02_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


class OutputLogger:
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


def _is_empty_row(row: dict) -> bool:
    return all((value or "").strip() == "" for value in row.values())


def _extract_endpoints_from_text(text: str) -> set[str]:
    endpoints: set[str] = set()
    if not text:
        return endpoints

    request_line_pattern = re.compile(
        r"\b(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s]+)\s+HTTP/\d(?:\.\d)?",
        re.IGNORECASE,
    )
    for match in request_line_pattern.findall(text):
        endpoints.add(match.strip())

    url_pattern = re.compile(r"https?://[^\s,\"]+", re.IGNORECASE)
    for url in url_pattern.findall(text):
        parsed = urlparse(url)
        endpoint = parsed.path or "/"
        if parsed.query:
            endpoint = f"{endpoint}?{parsed.query}"
        endpoints.add(endpoint)

    return endpoints


def _extract_endpoints_from_finding(row: dict) -> set[str]:
    fields_to_scan = [
        row.get("Application", ""),
        row.get("Observations", ""),
        row.get("Summary", ""),
        row.get("Implication", ""),
        row.get("Recommendation", ""),
        row.get("Instance Details", ""),
        row.get("Metadata", ""),
        row.get("Comment", ""),
    ]

    endpoints: set[str] = set()
    for text in fields_to_scan:
        endpoints.update(_extract_endpoints_from_text(text))
    return endpoints


def _parse_dast_request(raw_text: str) -> dict:
    """Parse raw HTTP request text from a finding into structured fields."""
    if not raw_text or not raw_text.strip():
        return {}

    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    if not lines:
        return {}

    method = ""
    path = ""
    version = ""
    headers: dict[str, str] = {}

    request_line = re.match(
        r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s]+)\s+(HTTP/\d(?:\.\d)?)$",
        lines[0],
        flags=re.IGNORECASE,
    )
    if request_line:
        method = request_line.group(1).upper()
        path = request_line.group(2)
        version = request_line.group(3)

    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()

    parsed = urlparse(path) if path else urlparse("")
    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    query_keys = [k for k, _ in query_items if k]

    tokens = _extract_search_chunks(path) if path else []
    referer = headers.get("referer", "")
    if referer:
        for token in _extract_search_chunks(referer):
            if token not in tokens:
                tokens.append(token)

    return {
        "method": method,
        "path": path,
        "http_version": version,
        "host": headers.get("host", ""),
        "referer": referer,
        "query_keys": query_keys,
        "tokens": tokens,
    }


def _extract_dast_request_from_finding(row: dict) -> dict:
    """Extract structured DAST request details from finding fields."""
    # Most datasets keep full HTTP request in Comment or Instance Details.
    primary_sources = [row.get("Comment", ""), row.get("Instance Details", "")]
    for source in primary_sources:
        parsed = _parse_dast_request(source)
        if parsed:
            return parsed

    # Fallback: derive at least method/path hints from Metadata URL.
    metadata_text = row.get("Metadata", "")
    match = re.search(r"URL\s*=\s*(https?://[^\s,]+)", metadata_text, flags=re.IGNORECASE)
    if match:
        url = match.group(1).strip()
        parsed = urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        return {
            "method": "GET",
            "path": path,
            "http_version": "",
            "host": parsed.netloc,
            "referer": "",
            "query_keys": [k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)],
            "tokens": _extract_search_chunks(path),
        }

    return {}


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

        response = self.client.invoke_model(
            modelId=MODEL_ID,
            body=json.dumps(body),
            contentType="application/json",
            accept="application/json",
        )
        result = json.loads(response["body"].read())
        return ChatMessage(role="assistant", content=result["content"][0]["text"])


@tool
def extract_findings_and_endpoints(csv_path: str = str(CSV_FILE)) -> dict:
    """
    Read findings from a CSV and extract endpoints from each finding.

    Args:
        csv_path (str): Path to CSV file containing findings.

    Returns:
        dict: A dictionary with findings and unique endpoints.
    """
    path = Path(csv_path)
    if not path.exists():
        return {"error": f"CSV file not found: {path}"}

    with path.open("r", encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    findings = [row for row in rows if not _is_empty_row(row)]
    finding_results = []
    all_endpoints: set[str] = set()

    for idx, row in enumerate(findings, start=1):
        endpoints = sorted(_extract_endpoints_from_finding(row))
        dast_request = _extract_dast_request_from_finding(row)
        # Ensure request path is included in endpoint candidates when available.
        if dast_request.get("path"):
            endpoints = sorted(set(endpoints + [dast_request["path"]]))
        all_endpoints.update(endpoints)
        finding_results.append(
            {
                "index": idx,
                "application": row.get("Application", "").strip(),
                "observation": row.get("Observations", "").strip(),
                "severity": row.get("Severity", "").strip(),
                "summary": row.get("Summary", "").strip(),
                "metadata": row.get("Metadata", "").strip(),
                "comment": row.get("Comment", "").strip(),
                "dast_request": dast_request,
                "endpoints": endpoints,
            }
        )

    unique_endpoints = sorted(all_endpoints)
    return {
        "finding_count": len(finding_results),
        "total_findings": len(finding_results),
        "findings": finding_results,
        "unique_endpoints": unique_endpoints,
        "total_endpoints": len(unique_endpoints),
    }


def _query_endpoint(endpoint: str, project_name: str = "") -> str:
    if not QUERY_SCRIPT.exists():
        return f"Query script not found: {QUERY_SCRIPT}"

    command = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "search", endpoint]
    if project_name:
        command.append(project_name)

    result = subprocess.run(
        command,
        cwd=str(DB_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    output = (result.stdout + "\n" + result.stderr).strip()
    if not output:
        output = "No output returned by query tool."
    return output


def _extract_search_chunks(endpoint: str) -> list[str]:
    """Break endpoint into searchable chunks (path parts + query keys/values)."""
    parsed = urlparse(endpoint)

    chunks: list[str] = []

    # Path chunks: /vulnerabilities/brute/ -> vulnerabilities, brute
    for segment in parsed.path.split("/"):
        segment = segment.strip().lower()
        if segment:
            # Split non-alphanumeric separators inside a segment if present.
            parts = re.split(r"[^a-z0-9_]+", segment)
            for part in parts:
                if part:
                    chunks.append(part)

    # Query chunks: username=admin&password=password&Login=Login
    # Include keys and values so terms like username/password/login are searchable.
    for key, value in parse_qsl(parsed.query, keep_blank_values=False):
        for token in (key, value):
            token = token.strip().lower()
            if token:
                parts = re.split(r"[^a-z0-9_]+", token)
                for part in parts:
                    if part:
                        chunks.append(part)

    # Keep order while removing duplicates.
    unique_chunks: list[str] = []
    seen = set()
    for chunk in chunks:
        if chunk not in seen:
            seen.add(chunk)
            unique_chunks.append(chunk)

    return unique_chunks


def _extract_candidate_basenames(query_output: str) -> list[str]:
    """Parse candidate file basenames from tabulated query_ast_database output."""
    candidates: list[str] = []
    seen = set()

    # Expected table rows look like:
    # | project | file.php | 12 | node_type | preview |
    row_pattern = re.compile(r"^\|\s*[^|]+\|\s*([^|]+)\|\s*\d+\s*\|")

    for line in query_output.splitlines():
        match = row_pattern.match(line)
        if not match:
            continue

        basename = match.group(1).strip()
        if not basename or basename.lower() == "file":
            continue

        key = basename.lower()
        if key not in seen:
            seen.add(key)
            candidates.append(basename)

    return candidates


def _get_db_connection():
    load_dotenv(DB_ENV_PATH)
    host = os.getenv("DB_HOST", "localhost")
    port = os.getenv("DB_PORT", "5432")
    user = os.getenv("DB_USER", "postgres")
    password = os.getenv("DB_PASSWORD", "")
    database = os.getenv("DB_NAME", "ast_database")

    if not password:
        raise RuntimeError(f"DB_PASSWORD not found in {DB_ENV_PATH}")

    return psycopg2.connect(
        host=host,
        port=port,
        user=user,
        password=password,
        database=database,
    )


def _get_project_metadata(project_name: str) -> dict:
    """Load project metadata via query_ast_database.py (metadata_json command)."""
    if not project_name:
        return {"error": "project_name is required to load metadata."}

    if not QUERY_SCRIPT.exists():
        return {"error": f"Query script not found: {QUERY_SCRIPT}"}

    command = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "metadata_json", project_name]
    result = subprocess.run(
        command,
        cwd=str(DB_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    raw = (result.stdout or "").strip()
    if not raw:
        err = (result.stderr or "").strip()
        return {"error": err or "metadata_json returned no output."}

    # query_ast_database.py prints a connection banner; parse the first JSON object line.
    payload = None
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                payload = json.loads(line)
                break
            except json.JSONDecodeError:
                continue

    if not isinstance(payload, dict):
        return {"error": "Could not parse metadata_json output."}

    if "error" in payload:
        return {"error": payload["error"]}

    rows = payload.get("rows", [])
    if not rows:
        return {"error": f"No metadata found for project '{project_name}'."}

    row = rows[0]
    return {
        "routing_style": row.get("routing_style") or "Unknown",
        "routing_files": row.get("routing_files") if isinstance(row.get("routing_files"), list) else [],
        "routing_reason": row.get("routing_reason") or "",
        "routing_evidence": row.get("routing_evidence") if isinstance(row.get("routing_evidence"), list) else [],
    }


def _query_project_metadata_text(project_name: str) -> str:
    """Query project metadata via query_ast_database.py and return printable output."""
    if not QUERY_SCRIPT.exists():
        return f"Query script not found: {QUERY_SCRIPT}"

    command = [sys.executable, "-X", "utf8", str(QUERY_SCRIPT), "metadata", project_name]
    result = subprocess.run(
        command,
        cwd=str(DB_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    output = (result.stdout + "\n" + result.stderr).strip()
    return output or "No metadata output returned by query tool."


def _load_routing_file_ast(file_hint: str, project_name: str) -> dict | None:
    """Resolve routing file hint to a project file and return AST JSON content."""
    if not file_hint:
        return None

    basename = os.path.basename(file_hint)
    like_path = f"%{file_hint}%"

    connection = _get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            SELECT f.filepath, f.ast_json
            FROM files f
            JOIN projects p ON p.project_id = f.project_id
            WHERE p.project_name = %s
              AND (
                  f.filepath = %s
                  OR LOWER(REGEXP_REPLACE(f.filepath, '^.*[\\\\/]', '')) = LOWER(%s)
                  OR f.filepath ILIKE %s
              )
            ORDER BY LENGTH(f.filepath) ASC
            LIMIT 1
            """,
            (project_name, file_hint, basename, like_path),
        )
        row = cursor.fetchone()
        if not row:
            return None
        return {"filepath": row[0], "ast_json": row[1]}
    finally:
        cursor.close()
        connection.close()


def _extract_route_snippets_for_endpoint(endpoint: str, ast_json: dict, hint_tokens: list[str] | None = None) -> list[dict]:
    """Extract likely route declaration snippets handling an endpoint from AST."""
    endpoint_path = (urlparse(endpoint).path or "").strip().lower()
    endpoint_chunks = _extract_search_chunks(endpoint)
    if hint_tokens:
        for token in hint_tokens:
            token = (token or "").strip().lower()
            if token and token not in endpoint_chunks:
                endpoint_chunks.append(token)

    results: list[dict] = []
    if not isinstance(ast_json, dict):
        return results

    def _clean_snippet(text: str) -> str:
        text = re.sub(r"\s+", " ", text or "").strip()
        return text[:240]

    def _unquote(value: str) -> str:
        value = (value or "").strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            return value[1:-1]
        return value

    def traverse(node):
        if not isinstance(node, dict):
            return

        if node.get("type") == "call_expression":
            call_text = node.get("text", "")
            call_text_lower = call_text.lower()

            method = None
            for m in ["get", "post", "put", "delete", "patch", "options", "head"]:
                if f".{m}(" in call_text_lower:
                    method = m.upper()
                    break

            if method:
                path_value = ""
                handler_value = ""

                for child in node.get("children", []):
                    if child.get("type") != "arguments":
                        continue
                    args = [
                        c for c in child.get("children", [])
                        if c.get("type") not in [",", "(", ")"]
                    ]
                    if args:
                        path_value = _unquote(args[0].get("text", ""))
                    if len(args) > 1:
                        handler_value = args[1].get("text", "")
                    break

                path_l = path_value.lower()
                matched_chunks = [chunk for chunk in endpoint_chunks if chunk in call_text_lower]

                direct_match = bool(
                    endpoint_path
                    and path_l
                    and (endpoint_path == path_l or endpoint_path.startswith(path_l) or path_l.startswith(endpoint_path))
                )
                fallback_match = len(matched_chunks) >= max(1, min(3, len(endpoint_chunks)))

                if direct_match or fallback_match:
                    results.append(
                        {
                            "method": method,
                            "route_path": path_value or "unknown",
                            "line": node.get("start", {}).get("row", 0) + 1,
                            "handler": _clean_snippet(handler_value) or "inline/unknown",
                            "code": _clean_snippet(call_text),
                            "direct_match": direct_match,
                            "matched_chunks": matched_chunks,
                        }
                    )

        for child in node.get("children", []):
            traverse(child)

    traverse(ast_json)
    results.sort(key=lambda item: (not item["direct_match"], -len(item["matched_chunks"]), item["line"]))
    return results


def _score_file_match(endpoint: str, dast_request: dict, file_record: dict, snippets: list[dict]) -> dict:
    """Score how likely a file contains code that runs for the endpoint request."""
    score = 0
    reasons: list[str] = []

    ast_text = json.dumps(file_record.get("ast_json", {}), ensure_ascii=False).lower()
    req_method = (dast_request.get("method", "") or "").upper()
    req_host = (dast_request.get("host", "") or "").lower()
    req_referer = (dast_request.get("referer", "") or "").lower()
    req_query_keys = [q.lower() for q in dast_request.get("query_keys", []) if q]
    req_tokens = [t.lower() for t in dast_request.get("tokens", []) if t]

    top = snippets[0] if snippets else {}
    if top.get("direct_match"):
        score += 15
        reasons.append("direct route-path match")

    snippet_method = (top.get("method", "") or "").upper()
    if req_method and snippet_method and req_method == snippet_method:
        score += 8
        reasons.append("HTTP method match")

    chunk_hits = top.get("matched_chunks", []) if isinstance(top.get("matched_chunks", []), list) else []
    if chunk_hits:
        score += min(8, len(chunk_hits) * 2)
        reasons.append(f"matched request tokens ({len(chunk_hits)})")

    query_hits = [key for key in req_query_keys if key in ast_text]
    if query_hits:
        score += min(6, len(query_hits) * 2)
        reasons.append(f"query keys in file ({', '.join(query_hits[:4])})")

    host_tokens = _extract_search_chunks(req_host)
    referer_tokens = _extract_search_chunks(req_referer)
    header_hits = [tok for tok in host_tokens + referer_tokens if tok in ast_text]
    if header_hits:
        score += min(4, len(header_hits))
        reasons.append("host/referer hints found")

    token_hits = [tok for tok in req_tokens if tok in ast_text]
    if token_hits:
        score += min(6, len(token_hits) // 2)
        reasons.append("request tokens found in file AST")

    if not reasons:
        reasons.append("weak heuristic fallback")

    return {
        "filepath": file_record.get("filepath", ""),
        "score": score,
        "reasons": reasons,
        "top_snippet": top,
    }


def _resolve_likely_files_from_basenames(
    basenames: list[str], endpoint_chunks: list[str], project_name: str = ""
) -> list[dict]:
    """
    Map noisy basename candidates to full file paths and rank by chunk overlap in AST text.
    """
    if not basenames:
        return []

    results: list[dict] = []

    connection = _get_db_connection()
    cursor = connection.cursor()

    try:
        for basename in basenames:
            query = """
                SELECT f.filepath, f.ast_json::text
                FROM files f
                JOIN projects p ON p.project_id = f.project_id
                WHERE LOWER(REGEXP_REPLACE(f.filepath, '^.*[\\\\/]', '')) = LOWER(%s)
            """
            params: list[str] = [basename]

            if project_name:
                query += " AND p.project_name = %s"
                params.append(project_name)

            if endpoint_chunks:
                query += " AND (" + " OR ".join(["f.ast_json::text ILIKE %s"] * len(endpoint_chunks)) + ")"
                params.extend([f"%{chunk}%" for chunk in endpoint_chunks])

            query += " LIMIT 50"
            cursor.execute(query, params)

            for filepath, ast_text in cursor.fetchall():
                ast_text_lower = (ast_text or "").lower()
                chunk_hits = [chunk for chunk in endpoint_chunks if chunk in ast_text_lower]
                score = len(chunk_hits)
                if score == 0:
                    continue

                results.append(
                    {
                        "basename": basename,
                        "filepath": filepath,
                        "score": score,
                        "matched_chunks": chunk_hits,
                    }
                )
    finally:
        cursor.close()
        connection.close()

    # Deduplicate by filepath and keep highest score.
    best_by_path: dict[str, dict] = {}
    for item in results:
        path = item["filepath"]
        prev = best_by_path.get(path)
        if prev is None or item["score"] > prev["score"]:
            best_by_path[path] = item

    ranked = sorted(best_by_path.values(), key=lambda item: item["score"], reverse=True)
    return ranked


@tool
def query_ast_database(endpoint: str, project_name: str = "") -> str:
    """
    Query the AST database for an endpoint using Database/query_ast_database.py.

    Args:
        endpoint (str): Endpoint/path string to search.
        project_name (str): Optional project name filter.

    Returns:
        str: Output from the query tool.
    """
    return _query_endpoint(endpoint, project_name)


@tool
def process_findings_and_query_ast(csv_path: str = str(CSV_FILE), project_name: str = "") -> str:
    """
    Run full workflow: read findings, extract endpoints, query AST DB, and build printable report.

    Args:
        csv_path (str): Path to findings CSV.
        project_name (str): Optional project filter for AST searches.

    Returns:
        str: Full report with findings, endpoints, and AST query outputs.
    """
    findings_data = extract_findings_and_endpoints(csv_path)
    if "error" in findings_data:
        return findings_data["error"]

    findings = findings_data.get("findings", [])
    endpoints = findings_data.get("unique_endpoints", [])

    lines = []
    lines.append(f"Total findings: {len(findings)}")
    lines.append(f"Total unique endpoints: {len(endpoints)}")
    lines.append("=" * 90)

    lines.append("")
    lines.append("PROJECT METADATA (READ FIRST)")
    lines.append("=" * 90)

    # Explicitly query metadata via Database/query_ast_database.py and print it in the report.
    metadata_query_output = _query_project_metadata_text(project_name)
    lines.append("Metadata Query Output (query_ast_database.py metadata):")
    lines.append(metadata_query_output)
    lines.append("-" * 90)

    metadata = _get_project_metadata(project_name)
    routing_file_records: list[dict] = []

    if "error" in metadata:
        lines.append(f"Metadata parse status: {metadata['error']}")
        lines.append("Routing-file endpoint verification skipped.")
    else:
        routing_files = metadata.get("routing_files", [])
        if routing_files:
            lines.append("Routing files loaded for analysis:")
            for file_hint in routing_files:
                resolved = _load_routing_file_ast(file_hint, project_name)
                if resolved:
                    routing_file_records.append(resolved)
                    lines.append(f"  - {resolved['filepath']} (loaded)")
                else:
                    lines.append(f"  - {file_hint} (not found in files table)")
        else:
            lines.append("Routing files loaded for analysis: Unknown")

    lines.append("=" * 90)

    for finding in findings:
        lines.append(f"Finding #{finding['index']}")
        lines.append(f"Application : {finding['application']}")
        lines.append(f"Observation : {finding['observation']}")
        lines.append(f"Severity    : {finding['severity']}")
        lines.append(f"Summary     : {finding['summary']}")
        dast_request = finding.get("dast_request", {})
        lines.append("DAST Request:")
        if dast_request:
            lines.append(f"  - method   : {dast_request.get('method', '') or 'Unknown'}")
            lines.append(f"  - path     : {dast_request.get('path', '') or 'Unknown'}")
            lines.append(f"  - host     : {dast_request.get('host', '') or 'Unknown'}")
            lines.append(f"  - referer  : {dast_request.get('referer', '') or 'Unknown'}")
            qkeys = dast_request.get("query_keys", [])
            lines.append(f"  - queryKey : {', '.join(qkeys) if qkeys else 'None'}")
        else:
            lines.append("  - Not found in finding fields")
        lines.append("Endpoints   :")
        if finding["endpoints"]:
            for endpoint in finding["endpoints"]:
                lines.append(f"  - {endpoint}")
        else:
            lines.append("  - None found")

        lines.append("Routing File Check:")
        if not finding["endpoints"]:
            lines.append("  - No endpoint in finding; cannot verify routing execution file.")
        elif not routing_file_records:
            lines.append("  - Routing files unavailable from metadata; check skipped.")
        else:
            hint_tokens = dast_request.get("tokens", []) if isinstance(dast_request, dict) else []
            for endpoint in finding["endpoints"]:
                scored_matches = []
                for record in routing_file_records:
                    snippets = _extract_route_snippets_for_endpoint(
                        endpoint,
                        record["ast_json"],
                        hint_tokens=hint_tokens,
                    )
                    if snippets:
                        scored_matches.append(_score_file_match(endpoint, dast_request, record, snippets))

                if scored_matches:
                    scored_matches.sort(key=lambda item: item["score"], reverse=True)
                    best = scored_matches[0]

                    lines.append(f"  - {endpoint}: YES, likely handled in routing file")
                    lines.append(f"      MOST_LIKELY_FILE={best['filepath']}")
                    lines.append(f"      confidence_score={best['score']}")
                    lines.append(f"      reasons={'; '.join(best['reasons'])}")

                    top_snippet = best["top_snippet"]
                    chunks_text = ", ".join(top_snippet["matched_chunks"][:8]) if top_snippet.get("matched_chunks") else "none"
                    lines.append(
                        f"      method={top_snippet.get('method', 'unknown')} | route_path={top_snippet.get('route_path', 'unknown')} | line={top_snippet.get('line', 0)} | direct_match={top_snippet.get('direct_match', False)}"
                    )
                    lines.append(f"      handler={top_snippet.get('handler', 'inline/unknown')}")
                    lines.append(f"      code={top_snippet.get('code', '')}")
                    lines.append(f"      chunks={chunks_text}")
                else:
                    lines.append(f"  - {endpoint}: NO clear match in metadata routing files")

        lines.append("-" * 90)

    if not endpoints:
        lines.append("No endpoints were extracted, AST search skipped.")
        return "\n".join(lines)

    lines.append("")
    lines.append("AST SEARCH RESULTS")
    lines.append("=" * 90)

    for endpoint in endpoints:
        lines.append("")
        lines.append(f"Endpoint: {endpoint}")
        lines.append("~" * 90)

        chunk_words = _extract_search_chunks(endpoint)
        if not chunk_words:
            lines.append("No chunks extracted from endpoint.")
            continue

        lines.append("Chunks:")
        lines.append("  - " + ", ".join(chunk_words))
        lines.append("")

        basename_hits: dict[str, int] = {}

        for chunk in chunk_words:
            lines.append(f"Search chunk: {chunk}")
            chunk_output = _query_endpoint(chunk, project_name)
            lines.append(chunk_output)

            for basename in _extract_candidate_basenames(chunk_output):
                basename_hits[basename] = basename_hits.get(basename, 0) + 1

            lines.append("-" * 60)

        if basename_hits:
            lines.append("Candidate file basenames from chunk searches:")
            for basename, count in sorted(basename_hits.items(), key=lambda x: x[1], reverse=True)[:20]:
                lines.append(f"  - {basename} (hits: {count})")

            lines.append("")
            lines.append("Likely handler files (resolved full paths, ranked):")
            try:
                ranked_files = _resolve_likely_files_from_basenames(
                    basenames=list(basename_hits.keys()),
                    endpoint_chunks=chunk_words,
                    project_name=project_name,
                )
                if ranked_files:
                    for item in ranked_files[:10]:
                        matched = ", ".join(item["matched_chunks"])
                        lines.append(
                            f"  - score={item['score']} | file={item['filepath']} | chunks={matched}"
                        )
                else:
                    lines.append("  - Could not resolve to full file paths with chunk overlap.")
            except Exception as exc:
                lines.append(f"  - File resolution failed: {exc}")
        else:
            lines.append("No candidate file basenames found from chunk searches.")

    return "\n".join(lines)


def main() -> None:
    project_name = sys.argv[1] if len(sys.argv) > 1 else ""

    model = BedrockModel()
    agent = CodeAgent(
        tools=[extract_findings_and_endpoints, query_ast_database, process_findings_and_query_ast],
        model=model,
        additional_authorized_imports=["json", "re", "collections"],
        executor_kwargs={"timeout_seconds": 900},
    )

    task = f"""
You are an AST security analysis agent.

Goal:
1) Extract findings and DAST request details from csv_path='{CSV_FILE}'.
2) Read project routing metadata first for project_name='{project_name}'.
3) Resolve routing files from metadata and inspect their AST/code evidence.
4) For each finding endpoint, match using endpoint path plus request fields (method, query keys, host, referer, request tokens).
5) Rank candidate files and select ONE most likely runtime file per endpoint.
6) Include concrete code evidence (route/handler snippet and line) for the selected file.
7) Return the final report.

Execution constraint:
- Call process_findings_and_query_ast exactly once with csv_path='{CSV_FILE}' and project_name='{project_name}'.
"""

    try:
        print(f"--- Agent02 Started: {datetime.now()} ---")
        print("Starting agent3 endpoint-to-AST search...")
        result = agent.run(task)
        print("\nAgent3 finished.\n")
        print(result)
    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


if __name__ == "__main__":
    main()