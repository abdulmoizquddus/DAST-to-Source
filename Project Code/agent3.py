import csv
import json
import os
import re
import subprocess
import sys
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
        all_endpoints.update(endpoints)
        finding_results.append(
            {
                "index": idx,
                "application": row.get("Application", "").strip(),
                "observation": row.get("Observations", "").strip(),
                "severity": row.get("Severity", "").strip(),
                "summary": row.get("Summary", "").strip(),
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

    for finding in findings:
        lines.append(f"Finding #{finding['index']}")
        lines.append(f"Application : {finding['application']}")
        lines.append(f"Observation : {finding['observation']}")
        lines.append(f"Severity    : {finding['severity']}")
        lines.append(f"Summary     : {finding['summary']}")
        lines.append("Endpoints   :")
        if finding["endpoints"]:
            for endpoint in finding["endpoints"]:
                lines.append(f"  - {endpoint}")
        else:
            lines.append("  - None found")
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
- Call process_findings_and_query_ast exactly once.
- Use csv_path='{CSV_FILE}' and project_name='{project_name}'.
- Return the tool output exactly as the final answer.
"""

    print("Starting agent3 endpoint-to-AST search...")
    result = agent.run(task)
    print("\nAgent3 finished.\n")
    print(result)


if __name__ == "__main__":
    main()