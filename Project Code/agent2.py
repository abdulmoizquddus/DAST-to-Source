import os
import json
import sys
import re
import subprocess
import boto3
import csv
from botocore.config import Config
from smolagents import CodeAgent, tool
from smolagents.models import Model, ChatMessage
from datetime import datetime

# 1. FORCE THE COLORS
os.environ["FORCE_COLOR"] = "1"

# 2. Setup Output
output_dir = "Filebase"
os.makedirs(output_dir, exist_ok=True)
log_filename = os.path.join(output_dir, f"agent2_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")

# 3. The "Format-Preserving" Tee
class OutputLogger:
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.log_file = open(filename, "w", encoding="utf-8")
        self.ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

    def write(self, message):
        self.terminal.write(message)
        self.log_file.write(self.ansi_escape.sub('', message))

    def flush(self):
        self.terminal.flush()
        self.log_file.flush()


logger = OutputLogger(log_filename)
sys.stdout = logger

PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"

# ==================== CONFIGURATION ====================
# Modify these variables to work with different codebases
# Example for DVWA:
#   FINDINGS_CSV = "Project Code/dvwa.csv"
#   PROJECT_NAME = "dvwa-master"
#   CODEBASE_PATH = "Test Codebases/dvwa-master"
#   FILE_EXTENSIONS = [".php"]  # PHP files for DVWA
#
# Example for Node.js app:
#   FINDINGS_CSV = "findings_nodejs.csv"
#   PROJECT_NAME = "my-nodejs-app"
#   CODEBASE_PATH = "Test Codebases/my-nodejs-app"
#   FILE_EXTENSIONS = [".js", ".ts"]

FINDINGS_CSV = "dvwa.csv"
PROJECT_NAME = "dvwa-master"
CODEBASE_PATH = "Test Codebases/dvwa-master"
FILE_EXTENSIONS = [".php", ".js", ".ts", ".py", ".java", ".cpp", ".c", ".go"]

# Paths
DB_DIR = os.path.abspath("Database")
DB_ENV_PATH = os.path.join(DB_DIR, ".env")


# BEDROCK MODEL WRAPPER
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

        for m in messages:
            if m.role == "system":
                system_prompt = m.content
                continue
            if m.role not in ("user", "assistant"):
                continue
            bedrock_messages.append({
                "role": m.role,
                "content": m.content
            })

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
        text = result["content"][0]["text"]

        return ChatMessage(role="assistant", content=text)


# TOOLS

@tool
def read_security_findings(csv_file: str, finding_index: int = 0) -> dict:
    """
    Read security findings from a CSV file and return a specific finding.
    Works with any CSV format containing security findings.
    Automatically extracts endpoint path from Metadata field if present.

    Args:
        csv_file (str): Path to the findings CSV file.
        finding_index (int): Index of the finding to read (0 = first finding).

    Returns:
        dict: The finding details with all available columns, plus extracted endpoint_path.
    """
    try:
        with open(csv_file, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            findings = list(reader)

            if not findings:
                return {"error": "No findings in CSV"}

            if finding_index >= len(findings):
                return {"error": f"Finding index {finding_index} out of range"}

            finding = findings[finding_index]

            # Extract all columns from the finding
            result = {
                "index": finding_index,
                "total_findings": len(findings),
            }

            # Add all CSV columns to result
            result.update(finding)

            # Extract endpoint path from various fields
            endpoint_path = None

            # Try to extract from Instance Details first
            if finding.get("Instance Details"):
                instance_details = finding.get("Instance Details", "").strip()
                # Look for HTTP path pattern like: GET /path/to/endpoint
                match = re.search(r'(GET|POST|PUT|DELETE|PATCH)\s+(/[^\s?]*)', instance_details)
                if match:
                    endpoint_path = match.group(2)

            # If not found, try Metadata field
            if not endpoint_path and finding.get("Metadata"):
                metadata = finding.get("Metadata", "")
                # Look for URL= pattern
                match = re.search(r'URL=([^\s,]+)', metadata)
                if match:
                    url = match.group(1)
                    # Extract path from URL (e.g., http://localhost/vulnerabilities/brute/ -> /vulnerabilities/brute/)
                    path_match = re.search(r'(http|https)?://[^/]+(/[^\s]*)', url)
                    if path_match:
                        endpoint_path = path_match.group(2)

            # Store extracted endpoint path
            if endpoint_path:
                result["extracted_endpoint_path"] = endpoint_path

            return result
    except Exception as e:
        return {"error": f"Failed to read CSV: {str(e)}"}


@tool
def query_ast_database(pattern: str, search_type: str = "search", project: str = None) -> str:
    """
    Query the AST database to find code patterns in the target project.
    Works with any project already imported in the database.

    Args:
        pattern (str): Search pattern (endpoint path, function name, variable, etc).
        search_type (str): Type of search - 'search' (for any pattern) or 'routes' (for route/endpoint definitions).
        project (str): Project name to search in. If None, uses the global PROJECT_NAME.

    Returns:
        str: JSON formatted query results with file paths and line numbers.
    """
    if project is None:
        project = PROJECT_NAME

    if DB_DIR not in sys.path:
        sys.path.insert(0, DB_DIR)

    try:
        from query_ast_database import FixedASTQuery

        query = FixedASTQuery()
        results = []

        if search_type == "search":
            # Search for pattern in AST
            query.cursor.execute("""
                SELECT
                    p.project_name,
                    f.filepath,
                    f.language,
                    f.ast_json
                FROM files f
                JOIN projects p ON f.project_id = p.project_id
                WHERE f.ast_json::text ILIKE %s AND p.project_name = %s
                ORDER BY f.filepath LIMIT 20
            """, (f'%{pattern}%', project))

            rows = query.cursor.fetchall()
            for project_name, filepath, language, ast_json in rows:
                results.append({
                    "filepath": filepath,
                    "language": language,
                    "pattern_found": True
                })

        elif search_type == "routes":
            # Search for route/endpoint definitions in any language
            query.cursor.execute("""
                SELECT
                    p.project_name,
                    f.filepath,
                    f.ast_json
                FROM files f
                JOIN projects p ON f.project_id = p.project_id
                WHERE (
                    f.ast_json::text ILIKE '%''%' || %s || '%''%'
                    OR f.ast_json::text ILIKE '%route%'
                    OR f.ast_json::text ILIKE '%endpoint%'
                    OR f.ast_json::text ILIKE '%path%'
                ) AND p.project_name = %s
                LIMIT 30
            """, (pattern, project))

            rows = query.cursor.fetchall()
            for project_name, filepath, ast_json in rows:
                results.append({
                    "filepath": filepath,
                    "contains_routes": True
                })

        query.close()

        return json.dumps(results) if results else json.dumps({"message": "No results found"})

    except Exception as e:
        return json.dumps({"error": str(e)})


@tool
def extract_endpoint_code(codebase_path: str, endpoint_path: str, search_keywords: str = "") -> str:
    """
    Extract vulnerable code from the codebase based on endpoint path and keywords.
    Works with any codebase and file extension.

    Args:
        codebase_path (str): Path to the codebase root directory.
        endpoint_path (str): The endpoint path from HTTP request or finding (e.g., '/api/users', '/admin/dashboard').
        search_keywords (str): Additional keywords to search for (comma-separated) to narrow down results.

    Returns:
        str: JSON formatted results with matching files and code snippets.
    """
    try:
        results = []

        # Extract path components for searching
        # e.g., "/vulnerabilities/exec/" -> ["vulnerabilities", "exec"]
        # e.g., "/api/users/profile" -> ["api", "users", "profile"]
        path_components = [p for p in endpoint_path.split('/') if p]

        # Parse keywords
        keywords = [k.strip().lower() for k in search_keywords.split(',') if k.strip()]

        # Search through the codebase
        for root, dirs, files in os.walk(codebase_path):
            for file in files:
                # Check if file has a supported extension
                if not any(file.endswith(ext) for ext in FILE_EXTENSIONS):
                    continue

                file_path = os.path.join(root, file)
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()

                        # Check if file matches search criteria
                        match_score = 0

                        # Check for endpoint path components
                        for component in path_components:
                            if component.lower() in content.lower():
                                match_score += 1

                        # Check for keywords
                        for keyword in keywords:
                            if keyword in content.lower():
                                match_score += 1

                        # If we have matches, include this file
                        if match_score > 0:
                            relative_path = os.path.relpath(file_path, codebase_path)
                            results.append({
                                "file_path": file_path,
                                "relative_path": relative_path,
                                "match_score": match_score,
                                "code_snippet": content[:1500] + ("..." if len(content) > 1500 else "")
                            })

                except Exception as e:
                    continue

        # Sort by match score descending
        results.sort(key=lambda x: x["match_score"], reverse=True)

        return json.dumps(results[:10]) if results else json.dumps({"message": "No matching files found"})

    except Exception as e:
        return json.dumps({"error": str(e)})


@tool
def extract_endpoint_handler_code(file_path: str, endpoint_path: str) -> str:
    """
    Extract the specific code handler for a given endpoint from a file.
    Focuses on finding the exact code block that processes the endpoint request.

    Args:
        file_path (str): Full path to the source file to analyze.
        endpoint_path (str): The endpoint path (e.g., '/vulnerabilities/exec/', '/api/users').

    Returns:
        str: JSON formatted results containing the endpoint-specific code blocks.
    """
    try:
        if not os.path.exists(file_path):
            return json.dumps({"error": f"File not found: {file_path}"})

        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            lines = content.split('\n')

        # Extract meaningful endpoint identifier from path
        # e.g., "/vulnerabilities/exec/" -> "exec"
        path_parts = [p for p in endpoint_path.split('/') if p]
        endpoint_name = path_parts[-1] if path_parts else ""

        results = []
        extracted_blocks = []

        # PHP-specific extraction (conditionals, function definitions)
        if file_path.endswith('.php'):
            patterns = [
                rf"if\s*\(\s*.*?(?:_GET|_POST|_REQUEST)\s*\[.*?['\"]({endpoint_name}|{endpoint_path.replace('/', '|')})['\"].*?\)",
                rf"(?:case|if)\s*['\"]({endpoint_name})['\"]",
                rf"function.*?{endpoint_name}.*?\(",
                rf"route\s*\(\s*['\"].*?{endpoint_name}",
            ]

        # Node.js/JavaScript-specific extraction (app.get/post/put/delete, etc)
        elif file_path.endswith(('.js', '.ts')):
            patterns = [
                rf"app\.(?:get|post|put|delete|patch)\s*\(\s*['\"].*?{endpoint_name}",
                rf"router\.(?:get|post|put|delete|patch)\s*\(\s*['\"].*?{endpoint_name}",
                rf"(?:function|const)\s+\w*{endpoint_name}\w*\s*[=\(\:]",
            ]

        # Python-specific extraction (Flask, Django routes)
        elif file_path.endswith('.py'):
            patterns = [
                rf"@(?:app|bp|route)\.(?:get|post|put|delete|patch)\s*\(\s*['\"].*?{endpoint_name}",
                rf"def\s+\w*{endpoint_name}\w*",
                rf"if\s+.*?{endpoint_name}",
            ]

        else:
            patterns = [
                rf"{endpoint_name}",
                rf"{endpoint_path}",
            ]

        # Find matching code blocks
        for i, line in enumerate(lines):
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Extract code block around the match
                    start_line = max(0, i - 5)
                    end_line = min(len(lines), i + 30)

                    block = '\n'.join(lines[start_line:end_line])

                    extracted_blocks.append({
                        "start_line": start_line + 1,
                        "end_line": end_line,
                        "match_line": i + 1,
                        "code_block": block,
                        "pattern_matched": pattern[:50]
                    })
                    break

        if extracted_blocks:
            results = extracted_blocks
        else:
            # Fallback: search for endpoint name in content
            search_matches = []
            for i, line in enumerate(lines):
                if endpoint_name.lower() in line.lower() or endpoint_path.lower() in line.lower():
                    start_line = max(0, i - 3)
                    end_line = min(len(lines), i + 15)
                    search_matches.append({
                        "start_line": start_line + 1,
                        "end_line": end_line,
                        "match_line": i + 1,
                        "code_block": '\n'.join(lines[start_line:end_line])
                    })

            results = search_matches[:5]

        return json.dumps(results) if results else json.dumps({"message": "No endpoint handler found"})

    except Exception as e:
        return json.dumps({"error": str(e)})


@tool
def read_source_file(file_path: str) -> str:
    """
    Read and return the content of a source file.

    Args:
        file_path (str): Full path to the source file.

    Returns:
        str: File content (first 5000 chars).
    """
    try:
        if not os.path.exists(file_path):
            return f"Error: File not found: {file_path}"

        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            return content[:5000] + ("..." if len(content) > 5000 else "")
    except Exception as e:
        return f"Error reading file: {str(e)}"


# CREATE AGENT
model = BedrockModel()

agent = CodeAgent(
    tools=[read_security_findings, query_ast_database, extract_endpoint_handler_code, read_source_file],
    model=model,
    additional_authorized_imports=["os", "re", "csv", "json"],
    executor_kwargs={"timeout_seconds": 900},
)


# CONFIGURATION FOR AGENT TASK
task = f"""
You have four tools: read_security_findings, query_ast_database, extract_endpoint_handler_code, read_source_file.

Your goal: Find and extract ONLY the code that handles the specific endpoint mentioned in the security finding.
IMPORTANT: Focus on the endpoint mentioned in the finding. Do NOT extract code for other vulnerabilities in the same file.

Target Project: {PROJECT_NAME}
Findings File: {FINDINGS_CSV}
Codebase: {CODEBASE_PATH}

CRITICAL INSTRUCTION: Use variable assignment to store values. Do NOT hardcode paths or values.

Steps (execute in order):
1. Use read_security_findings to read the first finding (index=0) from '{FINDINGS_CSV}'.
   CRITICAL: You MUST print/display the actual data returned from this tool call. Do not make up or assume data.

   Copy this code template EXACTLY:
   finding = read_security_findings('{FINDINGS_CSV}', 0)
   print("Finding data:", finding)

   Then print each field:
   application = finding.get('Application', 'N/A')
   print("Application: " + application)

   vulnerability = finding.get('Observations', 'N/A')
   print("Vulnerability: " + vulnerability)

   severity = finding.get('Severity', 'N/A')
   print("Severity: " + severity)

   summary = finding.get('Summary', 'N/A')
   print("Summary: " + summary)

   extracted_endpoint = finding.get('extracted_endpoint_path', 'N/A')
   print("Extracted Endpoint Path: " + extracted_endpoint)

   CRITICAL: Store the extracted endpoint in a variable named 'endpoint_to_query'
   endpoint_to_query = extracted_endpoint
   print("ENDPOINT TO QUERY IN DATABASE:", endpoint_to_query)

2. CRITICAL: Query the AST database using ONLY the 'endpoint_to_query' variable. Do NOT hardcode any path.

   Use this EXACT code:
   db_result = query_ast_database(pattern=endpoint_to_query, search_type='search', project='{PROJECT_NAME}')
   print("Database query result:")
   print(db_result)

   If the database returns:
   - An error
   - Empty/no results
   - Results with NO file paths/names

   Then STOP and QUIT. Print: "ERROR: Database query returned no useful file paths. Cannot proceed without database results."

3. Extract file paths from database results. Print each file path found.

4. CRITICAL: For each file path from database results, use extract_endpoint_handler_code:

   Use this code structure:
   handler = extract_endpoint_handler_code(file_path=database_file_path, endpoint_path=endpoint_to_query)
   print("Handler code from database file:")
   print(handler)

5. Use read_source_file if you need more context.

6. Print final report with:
   - Security finding summary
   - The endpoint_to_query value
   - Database results file paths
   - Code blocks that handle this endpoint
   - Vulnerability explanation
   - Exploitation examples

ABSOLUTE REQUIREMENTS:
- ALWAYS use variable assignment: endpoint_to_query = extracted_endpoint
- ALWAYS pass variables to tools, NEVER hardcode values like '/vulnerabilities/exec/'
- If you hardcode a path different from the extracted_endpoint, you will fail
- Print the endpoint_to_query value multiple times to verify it's correct
- Use ONLY database file paths in step 4, no filesystem searching
"""

try:
    print(f"--- Agent Started: {datetime.now()} ---")
    print(f"Findings File: {FINDINGS_CSV}")
    print(f"Project: {PROJECT_NAME}")
    print(f"Codebase: {CODEBASE_PATH}")
    print(f"Database: {DB_DIR}")
    print("-" * 80)
    result = agent.run(task)
    print(f"\n--- Done: {datetime.now()} ---")

finally:
    sys.stdout = sys.__stdout__
    logger.log_file.close()
