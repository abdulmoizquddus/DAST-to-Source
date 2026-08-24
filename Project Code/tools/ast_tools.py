"""
AST database query tools.
"""
import json
import re
import subprocess
import sys
from urllib.parse import parse_qsl, urlparse

from smolagents import tool
from . import config


@tool
def tokenize_endpoint(endpoint: str) -> list:
    """
    Break an endpoint path into searchable tokens.
    Example: /vulnerabilities/brute/ -> ['vulnerabilities', 'brute']

    Args:
        endpoint (str): The endpoint path (e.g., '/career/about/page1').

    Returns:
        list: List of token strings.
    """
    parsed = urlparse(endpoint)
    path = parsed.path or ""
    tokens = []

    for segment in path.split("/"):
        segment = segment.strip().lower()
        if not segment:
            continue
        parts = re.split(r"[^a-z0-9_]+", segment)
        for part in parts:
            if part and len(part) > 1:
                tokens.append(part)

    if parsed.query:
        for key, _ in parse_qsl(parsed.query):
            key = key.strip().lower()
            if key and len(key) > 1:
                tokens.append(key)

    unique_tokens = []
    seen = set()
    for token in tokens:
        if token not in seen:
            seen.add(token)
            unique_tokens.append(token)

    return unique_tokens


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
    if config.QUERY_SCRIPT is None or not config.QUERY_SCRIPT.exists():
        return {"error": f"Query script not found: {config.QUERY_SCRIPT}"}

    if not tokens:
        return {"error": "No tokens provided"}

    file_matches: dict[str, int] = {}
    token_results = []

    for token in tokens:
        cmd = [sys.executable, "-X", "utf8", str(config.QUERY_SCRIPT), "search", token]
        if project_name:
            cmd.append(project_name)

        result = subprocess.run(
            cmd,
            cwd=str(config.DB_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

        output = (result.stdout + "\n" + result.stderr).strip()
        files_found = []
        for line in output.splitlines():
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
            "raw_output": output[:1000],
        })

    ranked_files = sorted(
        file_matches.items(),
        key=lambda x: x[1],
        reverse=True
    )[:5]

    return {
        "token_search_results": token_results,
        "top_files": [{"file": f, "total_matches": c} for f, c in ranked_files],
        "total_unique_files": len(file_matches),
    }


@tool
def get_project_metadata(project_name: str) -> dict:
    """
    Query the database for project metadata including routing style and routing files.

    Args:
        project_name (str): The project name to get metadata for.

    Returns:
        dict: Project metadata including routing_style, routing_files, routing_reason.
    """
    if config.QUERY_SCRIPT is None or not config.QUERY_SCRIPT.exists():
        return {"error": f"Query script not found: {config.QUERY_SCRIPT}"}

    if not project_name:
        return {"error": "project_name is required"}

    cmd = [sys.executable, "-X", "utf8", str(config.QUERY_SCRIPT), "metadata_json", project_name]

    result = subprocess.run(
        cmd,
        cwd=str(config.DB_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    raw_output = (result.stdout or "").strip()

    if not raw_output:
        return {"error": result.stderr or "No output from metadata query"}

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


@tool
def find_definition(name: str, project_name: str, node_type: str = "") -> dict:
    """
    Search the AST database for a function, class, or method definition.

    Args:
        name (str): Name of the function, class, or method to find.
        project_name (str): Project name to search in.
        node_type (str): Optional filter by node type (e.g., 'function', 'class', 'method').

    Returns:
        dict: Contains file path, line number, and context for the definition.
    """
    if config.QUERY_SCRIPT is None or not config.QUERY_SCRIPT.exists():
        return {"error": f"Query script not found: {config.QUERY_SCRIPT}"}

    cmd = [sys.executable, "-X", "utf8", str(config.QUERY_SCRIPT), "search", name]
    if project_name:
        cmd.append(project_name)

    result = subprocess.run(
        cmd,
        cwd=str(config.DB_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    output = (result.stdout + "\n" + result.stderr).strip()
    definitions = []

    for line in output.splitlines():
        match = re.match(
            r"^\|\s*([^|]+)\|\s*([^|]+)\|\s*(\d+)\s*\|\s*([^|]+)\|\s*([^|]*)\|",
            line
        )
        if match:
            proj, file, line_num, ntype, preview = [m.strip() for m in match.groups()]
            if file.lower() == "file":
                continue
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
        "definitions": definitions[:10],
        "total_found": len(definitions),
    }
