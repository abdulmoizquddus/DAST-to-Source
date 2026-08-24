"""
DAST findings extraction tools.
"""
import csv
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

from smolagents import tool
from . import config


@tool
def read_findings_from_csv() -> list:
    """
    Read security findings from the configured CSV file.
    Returns a LIST of findings that you can index directly with [0], [1], etc.

    Returns:
        list: List of finding dicts. Access first finding with result[0].
    """
    if config.CSV_FILE is None:
        return {"error": "CSV file not configured. Pass --csv argument."}
    path = Path(config.CSV_FILE)
    if not path.exists():
        return {"error": f"CSV file not found: {path}"}

    # Try multiple encodings to handle different CSV file formats
    rows = None
    for encoding in ['utf-8', 'utf-8-sig', 'cp1252', 'latin-1']:
        try:
            with path.open("r", encoding=encoding, newline="") as file:
                rows = list(csv.DictReader(file))
            break  # Success, exit loop
        except UnicodeDecodeError:
            continue  # Try next encoding

    if rows is None:
        # Last resort: UTF-8 with error replacement
        with path.open("r", encoding="utf-8", errors="replace", newline="") as file:
            rows = list(csv.DictReader(file))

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


@tool
def extract_dast_request(finding: dict) -> dict:
    """
    Extract DAST HTTP request details and endpoint from a finding.

    Args:
        finding (dict): A single finding from the CSV (use output from read_findings_from_csv).

    Returns:
        dict: Structured DAST request with method, path, endpoint, host, query params, etc.
    """
    def extract_url_from_field(field_content: str) -> dict | None:
        if not field_content:
            return None
        url_match = re.search(r"URL\s*=\s*(https?://[^\s,\n]+)", field_content, re.IGNORECASE)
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
                "raw_request": field_content[:500],
            }
        return None

    raw_request = finding.get("comment", "") or finding.get("instance_details", "")
    method = ""
    path = ""
    headers = {}

    if raw_request.strip():
        lines = [line.strip() for line in raw_request.splitlines() if line.strip()]
        if lines:
            for i, line in enumerate(lines):
                request_match = re.match(
                    r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s]+)\s+HTTP/\d(?:\.\d)?$",
                    line,
                    re.IGNORECASE,
                )
                if request_match:
                    method = request_match.group(1).upper()
                    path = request_match.group(2)
                    for header_line in lines[i + 1:]:
                        if ":" in header_line:
                            key, value = header_line.split(":", 1)
                            headers[key.strip().lower()] = value.strip()
                    break

    if not method or not path:
        for field in ["metadata", "comment", "summary"]:
            result = extract_url_from_field(finding.get(field, ""))
            if result:
                return result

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
        "raw_request": raw_request[:500],
    }
