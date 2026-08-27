"""
Security Vulnerability Validator - LangChain Version
=====================================================
Validates DAST findings by sending requests to live applications
to determine if vulnerabilities are True Positives (TP) or False Positives (FP).

Usage:
    python agent_validator_langchain.py --analyzer-result result.json --csv findings.csv
    python agent_validator_langchain.py --analyzer-result - --csv findings.csv  # Read from stdin
"""

import csv
import json
import os
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Type
from urllib.parse import parse_qsl

import boto3
import requests
from botocore.config import Config
from langchain_aws import ChatBedrock
from langchain_core.prompts import PromptTemplate
from langchain_core.tools import BaseTool
from langchain_core.messages import ToolMessage
from pydantic import BaseModel, Field


# === CONFIGURATION ===
BASE_DIR = Path(__file__).resolve().parent.parent  # Go up one level from agents/
SKILLS_DIR = BASE_DIR / "skills"
REG_LOGIN_TEMPLATE = BASE_DIR / "templates" / "reg_login_template.txt"

# Import centralized config
from agents.config import (
    AWS_PROFILE as PROFILE_NAME,
    AWS_REGION as REGION,
    BEDROCK_MODEL_ID as MODEL_ID,
    BEDROCK_READ_TIMEOUT,
    BEDROCK_CONNECT_TIMEOUT,
)


# === OUTPUT LOGGING ===
os.environ["FORCE_COLOR"] = "1"
OUTPUT_DIR = BASE_DIR / "filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = OUTPUT_DIR / f"langchain_validator_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"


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
# VALIDATION PAYLOADS AND PATTERNS
# =============================================================================

VALIDATION_PAYLOADS = {
    "XSS": [
        '<script>alert("VALIDATOR-{uuid}")</script>',
        '<img src=x onerror=alert("VALIDATOR-{uuid}")>',
        '"><script>alert("VALIDATOR-{uuid}")</script>',
    ],
    "Stored XSS": [
        '<script>alert("VALIDATOR-{uuid}")</script>',
        '<img src=x onerror=alert("VALIDATOR-{uuid}")>',
        '<svg onload=alert("VALIDATOR-{uuid}")>',
    ],
    "Reflected XSS": [
        '<script>alert("VALIDATOR-{uuid}")</script>',
        '"><img src=x onerror=alert("VALIDATOR-{uuid}")>',
    ],
    "SQL Injection": [
        "' OR '1'='1",
        "1' OR '1'='1' --",
        "' UNION SELECT NULL--",
        "admin'--",
    ],
    "Command Injection": [
        "; echo VALIDATOR-{uuid}",
        "| echo VALIDATOR-{uuid}",
        "$(echo VALIDATOR-{uuid})",
    ],
    "Path Traversal": [
        "../../../etc/passwd",
        "....//....//....//etc/passwd",
    ],
}

VERIFICATION_PATTERNS = {
    "XSS": [
        r'<script>alert\("VALIDATOR-[^"]+"\)</script>',
        r'onerror=alert\("VALIDATOR-[^"]+"\)',
        r'onload=alert\("VALIDATOR-[^"]+"\)',
    ],
    "Stored XSS": [
        r'<script>alert\("VALIDATOR-[^"]+"\)</script>',
        r'onerror=alert\("VALIDATOR-[^"]+"\)',
        r'onload=alert\("VALIDATOR-[^"]+"\)',
    ],
    "SQL Injection": [
        r"error.*sql",
        r"syntax.*error",
        r"authentication.*bypass",
    ],
    "Command Injection": [
        r"VALIDATOR-[a-f0-9-]+",
        r"root:.*:0:0:",
    ],
    "Path Traversal": [
        r"root:.*:0:0:",
        r"\[boot loader\]",
    ],
}


# =============================================================================
# RUNTIME STATE
# =============================================================================
CSV_FILE_PATH: Path = None


# =============================================================================
# LANGCHAIN TOOL DEFINITIONS
# =============================================================================

class GetFindingFromCSVInput(BaseModel):
    vulnerability_type: str = Field(description="Type of vulnerability to find (e.g., 'Stored XSS', 'SQL Injection')")
    endpoint: str = Field(description="The endpoint path to match (e.g., '/rest/products/6/reviews')")


class GetFindingFromCSVTool(BaseTool):
    name: str = "get_finding_from_csv"
    description: str = "Get the raw HTTP request from findings.csv for a specific vulnerability and endpoint. Returns the full request with headers and body."
    args_schema: Type[BaseModel] = GetFindingFromCSVInput

    def _run(self, vulnerability_type: str, endpoint: str) -> str:
        if CSV_FILE_PATH is None or not CSV_FILE_PATH.exists():
            return json.dumps({"error": "CSV file not configured or not found"})

        try:
            with open(CSV_FILE_PATH, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    summary = row.get('Summary', '').lower()
                    comment = row.get('Comment', '')

                    if vulnerability_type.lower() in summary or vulnerability_type.lower() in row.get('Observations', '').lower():
                        if endpoint in comment:
                            return json.dumps({
                                "found": True,
                                "vulnerability": row.get('Observations', ''),
                                "severity": row.get('Severity', ''),
                                "summary": row.get('Summary', ''),
                                "raw_request": comment,
                            })

            return json.dumps({"found": False, "error": f"No finding matching '{vulnerability_type}' and '{endpoint}'"})
        except Exception as e:
            return json.dumps({"error": f"Failed to read CSV: {e}"})


class ParseRawRequestInput(BaseModel):
    raw_request: str = Field(description="Raw HTTP request string to parse")


class ParseRawRequestTool(BaseTool):
    name: str = "parse_raw_request"
    description: str = "Parse a raw HTTP request string into structured components (method, URL, headers, body)."
    args_schema: Type[BaseModel] = ParseRawRequestInput

    def _run(self, raw_request: str) -> str:
        lines = raw_request.strip().split('\n')
        if not lines:
            return json.dumps({"error": "Empty request"})

        request_line_match = re.match(
            r'^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s]+)\s+HTTP/[\d.]+',
            lines[0].strip(),
            re.IGNORECASE
        )

        if not request_line_match:
            return json.dumps({"error": f"Invalid request line: {lines[0]}"})

        method = request_line_match.group(1).upper()
        path = request_line_match.group(2)

        headers = {}
        body = ""
        body_started = False

        for line in lines[1:]:
            line_stripped = line.strip()
            if not line_stripped and not body_started:
                body_started = True
                continue

            if body_started:
                body += line + "\n"
            elif ':' in line_stripped:
                key, value = line_stripped.split(':', 1)
                headers[key.strip()] = value.strip()

        body = body.strip()
        host = headers.get('Host', headers.get('host', ''))
        scheme = 'https' if '443' in host else 'http'
        full_url = f"{scheme}://{host}{path}"
        content_type = headers.get('Content-Type', headers.get('content-type', ''))

        parsed_body = None
        if body:
            if 'application/json' in content_type:
                try:
                    parsed_body = json.loads(body)
                except json.JSONDecodeError:
                    parsed_body = body
            else:
                parsed_body = dict(parse_qsl(body)) if '=' in body else body

        return json.dumps({
            "method": method,
            "url": full_url,
            "path": path,
            "host": host,
            "headers": headers,
            "body": body,
            "parsed_body": parsed_body,
            "content_type": content_type,
        })


class GetValidationPayloadsInput(BaseModel):
    vulnerability_type: str = Field(description="Type of vulnerability (e.g., 'Stored XSS', 'SQL Injection')")


class GetValidationPayloadsTool(BaseTool):
    name: str = "get_validation_payloads"
    description: str = "Get validation payloads for testing a specific vulnerability type. Returns payloads with unique markers for verification."
    args_schema: Type[BaseModel] = GetValidationPayloadsInput

    def _run(self, vulnerability_type: str) -> str:
        marker_uuid = str(uuid.uuid4())[:8]

        vuln_key = None
        vuln_lower = vulnerability_type.lower()
        for key in VALIDATION_PAYLOADS:
            if key.lower() in vuln_lower or vuln_lower in key.lower():
                vuln_key = key
                break

        if not vuln_key:
            return json.dumps({
                "error": f"No payloads for vulnerability type: {vulnerability_type}",
                "available_types": list(VALIDATION_PAYLOADS.keys()),
            })

        payloads = [p.format(uuid=marker_uuid) for p in VALIDATION_PAYLOADS[vuln_key]]

        return json.dumps({
            "vulnerability_type": vuln_key,
            "marker_uuid": marker_uuid,
            "payloads": payloads,
        })


class InjectPayloadInput(BaseModel):
    body: str = Field(description="Original request body")
    parameter: str = Field(description="Parameter name to inject into (e.g., 'message', 'email')")
    payload: str = Field(description="Payload to inject")
    content_type: str = Field(description="Content-Type of the body")


class InjectPayloadTool(BaseTool):
    name: str = "inject_payload"
    description: str = "Inject a validation payload into a specific parameter of the request body."
    args_schema: Type[BaseModel] = InjectPayloadInput

    def _run(self, body: str, parameter: str, payload: str, content_type: str) -> str:
        if 'application/json' in content_type:
            try:
                data = json.loads(body)
                if parameter in data:
                    data[parameter] = payload
                else:
                    for key in data:
                        if parameter.lower() in key.lower():
                            data[key] = payload
                            break
                    else:
                        data[parameter] = payload
                return json.dumps({"modified_body": json.dumps(data), "parameter": parameter, "payload": payload})
            except json.JSONDecodeError:
                return json.dumps({"error": "Failed to parse JSON body"})
        else:
            parts = dict(parse_qsl(body))
            parts[parameter] = payload
            modified = '&'.join(f"{k}={v}" for k, v in parts.items())
            return json.dumps({"modified_body": modified, "parameter": parameter, "payload": payload})


class SendRequestInput(BaseModel):
    method: str = Field(description="HTTP method (GET, POST, PUT, etc.)")
    url: str = Field(description="Full URL to send request to")
    headers: dict = Field(description="HTTP headers dictionary")
    body: str = Field(default="", description="Request body (optional, for JSON/form data)")
    file_upload: dict = Field(default=None, description="For file uploads: {filename: 'test.php', content: 'file content', field_name: 'file'}. When provided, sends as multipart/form-data.")


class SendRequestTool(BaseTool):
    name: str = "send_request"
    description: str = "Send an HTTP request to the target application. For file uploads, use file_upload parameter with filename, content, and field_name. Returns response status, headers, and body."
    args_schema: Type[BaseModel] = SendRequestInput

    def _run(self, method: str, url: str, headers: dict, body: str = "", file_upload: dict = None) -> str:
        headers_to_send = {k: v for k, v in headers.items()
                          if k.lower() not in ['host', 'content-length', 'connection']}

        try:
            if file_upload:
                headers_to_send = {k: v for k, v in headers_to_send.items()
                                   if k.lower() != 'content-type'}

                filename = file_upload.get("filename", "test.txt")
                content = file_upload.get("content", "")
                field_name = file_upload.get("field_name", "file")

                files = {field_name: (filename, content.encode() if isinstance(content, str) else content, "application/octet-stream")}

                response = requests.request(
                    method=method,
                    url=url,
                    headers=headers_to_send,
                    files=files,
                    timeout=15,
                    verify=False,
                    allow_redirects=False
                )
            else:
                response = requests.request(
                    method=method,
                    url=url,
                    headers=headers_to_send,
                    data=body if body else None,
                    timeout=15,
                    verify=False,
                    allow_redirects=False
                )

            return json.dumps({
                "success": True,
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "body": response.text[:10000],
                "elapsed_ms": response.elapsed.total_seconds() * 1000,
            })
        except requests.exceptions.Timeout:
            return json.dumps({"success": False, "error": "Request timed out"})
        except requests.exceptions.ConnectionError as e:
            return json.dumps({"success": False, "error": f"Connection error: {str(e)}"})
        except Exception as e:
            return json.dumps({"success": False, "error": f"Request failed: {str(e)}"})


class VerifyExploitationInput(BaseModel):
    vulnerability_type: str = Field(description="Type of vulnerability being tested")
    response_body: str = Field(description="Response body to check for exploitation evidence")
    marker_uuid: str = Field(description="Unique marker UUID used in payload")
    payload: str = Field(description="The payload that was sent")


class VerifyExploitationTool(BaseTool):
    name: str = "verify_exploitation"
    description: str = "Verify if exploitation was successful by checking response for payload/markers. Returns TRUE_POSITIVE or FALSE_POSITIVE."
    args_schema: Type[BaseModel] = VerifyExploitationInput

    def _run(self, vulnerability_type: str, response_body: str, marker_uuid: str, payload: str) -> str:
        vuln_key = None
        vuln_lower = vulnerability_type.lower()
        for key in VERIFICATION_PATTERNS:
            if key.lower() in vuln_lower or vuln_lower in key.lower():
                vuln_key = key
                break

        if marker_uuid and marker_uuid in response_body:
            return json.dumps({
                "result": "TRUE_POSITIVE",
                "confidence": "HIGH",
                "evidence": f"Marker '{marker_uuid}' found in response - payload executed/stored without sanitization",
            })

        if vuln_key and vuln_key in VERIFICATION_PATTERNS:
            for pattern in VERIFICATION_PATTERNS[vuln_key]:
                match = re.search(pattern, response_body, re.IGNORECASE)
                if match:
                    return json.dumps({
                        "result": "TRUE_POSITIVE",
                        "confidence": "MEDIUM",
                        "evidence": f"Pattern matched: {match.group(0)}",
                    })

        if 'xss' in vuln_lower:
            xss_indicators = ['<script', 'onerror=', 'onload=', 'javascript:', '<svg', '<img src=x']
            for indicator in xss_indicators:
                if indicator in response_body and indicator in payload.lower():
                    return json.dumps({
                        "result": "TRUE_POSITIVE",
                        "confidence": "MEDIUM",
                        "evidence": f"XSS indicator '{indicator}' found unescaped in response",
                    })

        if 'sql' in vuln_lower:
            if response_body and ('error' not in response_body.lower()):
                if "' OR '1'='1" in payload or "admin'--" in payload:
                    return json.dumps({
                        "result": "LIKELY_TRUE_POSITIVE",
                        "confidence": "LOW",
                        "evidence": "SQL injection payload accepted without error - may indicate bypass",
                    })

        return json.dumps({
            "result": "FALSE_POSITIVE",
            "confidence": "MEDIUM",
            "evidence": "Payload not found in response or was properly escaped/sanitized",
        })


class GetAuthTemplateInput(BaseModel):
    template_type: str = Field(description="Type of template: 'registration' or 'login'")


class GetAuthTemplateTool(BaseTool):
    name: str = "get_auth_template"
    description: str = "Get the registration or login HTTP request template. Use this when the vulnerability requires authentication to test."
    args_schema: Type[BaseModel] = GetAuthTemplateInput

    def _run(self, template_type: str) -> str:
        if not REG_LOGIN_TEMPLATE.exists():
            return json.dumps({"error": "Auth template file not found"})

        try:
            content = REG_LOGIN_TEMPLATE.read_text(encoding="utf-8")

            if template_type.lower() == "registration":
                match = re.search(r'Registeration\s*\n\s*\n(.*?)(?=\n\s*\n\s*Login|\Z)', content, re.DOTALL)
                if match:
                    return json.dumps({
                        "template_type": "registration",
                        "raw_request": match.group(1).strip(),
                    })
            elif template_type.lower() == "login":
                match = re.search(r'Login\s*\n\s*\n(.*)', content, re.DOTALL)
                if match:
                    return json.dumps({
                        "template_type": "login",
                        "raw_request": match.group(1).strip(),
                    })

            return json.dumps({"error": f"Template type '{template_type}' not found. Use 'registration' or 'login'"})
        except Exception as e:
            return json.dumps({"error": f"Failed to read template: {e}"})


class RegisterUserInput(BaseModel):
    host: str = Field(description="Target host (e.g., '127.0.0.1:3000')")
    email: str = Field(default="", description="Email for registration (auto-generated if empty)")
    password: str = Field(default="TestPass123!", description="Password for registration")


class RegisterUserTool(BaseTool):
    name: str = "register_user"
    description: str = "Register a new user on the target application. Returns the registration response. Use a unique email to avoid conflicts."
    args_schema: Type[BaseModel] = RegisterUserInput

    def _run(self, host: str, email: str = "", password: str = "TestPass123!") -> str:
        if not email:
            unique_id = str(uuid.uuid4())[:8]
            email = f"validator_{unique_id}@test.com"

        scheme = 'https' if '443' in host else 'http'
        url = f"{scheme}://{host}/api/Users/"

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
        }

        body = json.dumps({
            "email": email,
            "password": password,
            "passwordRepeat": password,
            "securityQuestion": {
                "id": 11,
                "question": "Your favorite book?",
                "createdAt": datetime.now().isoformat() + "Z",
                "updatedAt": datetime.now().isoformat() + "Z"
            },
            "securityAnswer": "TestAnswer"
        })

        try:
            response = requests.post(
                url,
                headers=headers,
                data=body,
                timeout=15,
                verify=False
            )

            return json.dumps({
                "success": response.status_code in [200, 201],
                "status_code": response.status_code,
                "email": email,
                "password": password,
                "response": response.text[:1000],
            })
        except Exception as e:
            return json.dumps({"success": False, "error": str(e)})


class LoginUserInput(BaseModel):
    host: str = Field(description="Target host (e.g., '127.0.0.1:3000')")
    email: str = Field(description="Email to login with")
    password: str = Field(description="Password to login with")


class LoginUserTool(BaseTool):
    name: str = "login_user"
    description: str = "Login a user and get authentication token. Returns the token to use in subsequent requests."
    args_schema: Type[BaseModel] = LoginUserInput

    def _run(self, host: str, email: str, password: str) -> str:
        scheme = 'https' if '443' in host else 'http'
        url = f"{scheme}://{host}/rest/user/login"

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
        }

        body = json.dumps({
            "email": email,
            "password": password
        })

        try:
            response = requests.post(
                url,
                headers=headers,
                data=body,
                timeout=15,
                verify=False
            )

            response_data = response.json() if response.status_code == 200 else {}
            token = response_data.get("authentication", {}).get("token", "")

            return json.dumps({
                "success": response.status_code == 200 and bool(token),
                "status_code": response.status_code,
                "token": token,
                "email": email,
                "response": response.text[:500],
            })
        except Exception as e:
            return json.dumps({"success": False, "error": str(e)})


class UpdateRequestWithTokenInput(BaseModel):
    headers: dict = Field(description="Original headers dictionary")
    token: str = Field(description="Authentication token from login")


class UpdateRequestWithTokenTool(BaseTool):
    name: str = "update_request_with_token"
    description: str = "Update request headers with a fresh authentication token. Use this to replace expired tokens in the original request."
    args_schema: Type[BaseModel] = UpdateRequestWithTokenInput

    def _run(self, headers: dict, token: str) -> str:
        updated_headers = headers.copy()
        updated_headers["Authorization"] = f"Bearer {token}"

        if "Cookie" in updated_headers:
            cookies = updated_headers["Cookie"]
            if "token=" in cookies:
                cookies = re.sub(r'token=[^;]+', f'token={token}', cookies)
            else:
                cookies += f"; token={token}"
            updated_headers["Cookie"] = cookies

        return json.dumps({
            "updated_headers": updated_headers,
            "token_added": True,
        })


class SubmitValidationResultInput(BaseModel):
    finding_id: str = Field(description="Identifier for the finding (vulnerability type + endpoint)")
    validation_result: str = Field(description="TRUE_POSITIVE, FALSE_POSITIVE, or INCONCLUSIVE")
    confidence: str = Field(description="HIGH, MEDIUM, or LOW")
    evidence: str = Field(description="Evidence supporting the determination")
    payloads_tested: list = Field(description="List of payloads that were tested")
    successful_payload: str = Field(default="", description="The payload that succeeded (if TP)")
    request_sent: dict = Field(default={}, description="The request that was sent (method, url, body)")
    response_received: dict = Field(default={}, description="The response received (status_code, body snippet)")


class SubmitValidationResultTool(BaseTool):
    name: str = "submit_validation_result"
    description: str = "Submit the final validation result after testing. This completes the validation process."
    args_schema: Type[BaseModel] = SubmitValidationResultInput

    def _run(
        self,
        finding_id: str,
        validation_result: str,
        confidence: str,
        evidence: str,
        payloads_tested: list,
        successful_payload: str = "",
        request_sent: dict = None,
        response_received: dict = None
    ) -> str:
        return json.dumps({
            "status": "complete",
            "finding_id": finding_id,
            "validation_result": validation_result,
            "confidence": confidence,
            "evidence": evidence,
            "payloads_tested": payloads_tested,
            "successful_payload": successful_payload,
            "request_sent": request_sent or {},
            "response_received": response_received or {},
            "timestamp": datetime.now().isoformat(),
        })


# =============================================================================
# AGENT IMPLEMENTATION
# =============================================================================

SYSTEM_PROMPT = """You are a security vulnerability validator agent. Your task is to validate DAST findings by sending requests to a live application to determine if vulnerabilities are True Positives (TP) or False Positives (FP).

## Validation Process

1. **Get the raw request** from the CSV using get_finding_from_csv
2. **Parse the request** using parse_raw_request to extract method, URL, headers, body
3. **Check if authentication is needed** - if the request has Authorization header or token in cookies:
   - Use register_user to create a new test account
   - Use login_user to get a fresh token
   - Use update_request_with_token to update headers with the new token
4. **Get validation payloads** for the vulnerability type
5. **For each payload:**
   - Inject the payload into the vulnerable parameter using inject_payload
   - Send the modified request using send_request
   - For Stored XSS: Also send a GET request to retrieve stored data
   - Verify if exploitation succeeded using verify_exploitation
6. **Submit the result** using submit_validation_result

## Authentication Handling

If you get a 401 Unauthorized or 403 Forbidden response, or if the original request contains authentication tokens:
1. Register a new user: register_user(host="127.0.0.1:3000")
2. Login with that user: login_user(host, email, password)
3. Update headers: update_request_with_token(headers, token)
4. Retry the request with updated headers

## Important Notes

- For **Stored XSS**: After sending the PUT/POST with payload, send a GET to the same endpoint to retrieve the stored data and check if the payload is reflected
- For **SQL Injection**: Look for authentication bypass, error messages, or unexpected data in response
- For **Reflected XSS**: Check if the payload appears unescaped in the immediate response
- For **File Upload vulnerabilities**: Use send_request with file_upload parameter. Create your own test filenames (e.g., .php, .sh, .exe, double extensions) and file content. Check if dangerous extensions are accepted (200/201 response) - that indicates vulnerability.
- Use the marker_uuid to identify your specific payload in responses
- Test multiple payloads if the first one fails
- If the application is not reachable, report as INCONCLUSIVE

When submitting the result, include:
- request_sent: {method, url, body} of the request you sent
- response_received: {status_code, body} snippet of the response (first 500 chars of body)

Always submit a final result using submit_validation_result."""


def run_agent(llm, tools, task: str, max_iterations: int = 15) -> dict:
    """Run the agent loop with tool calling."""

    tools_dict = {tool.name: tool for tool in tools}
    llm_with_tools = llm.bind_tools(tools)

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": task}
    ]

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
        print(f"Assistant: {response.content[:500] if response.content else '[No text content]'}...")

        if not response.tool_calls:
            print("\n[Agent finished - no more tool calls]")
            print(f"[Token Usage] Input: {total_input_tokens}, Output: {total_output_tokens}")

            if response.content:
                try:
                    json_match = re.search(r'\{[^{}]*"validation_result"[^{}]*\}', response.content, re.DOTALL)
                    if json_match:
                        result = json.loads(json_match.group())
                        result["token_usage"] = {
                            "input_tokens": total_input_tokens,
                            "output_tokens": total_output_tokens,
                        }
                        return result
                except:
                    pass

            return {
                "status": "partial",
                "notes": "Agent finished without structured output",
                "raw_output": response.content,
                "token_usage": {
                    "input_tokens": total_input_tokens,
                    "output_tokens": total_output_tokens,
                }
            }

        messages.append(response)

        for tool_call in response.tool_calls:
            tool_name = tool_call["name"]
            tool_args = tool_call["args"]
            tool_id = tool_call["id"]

            print(f"\n[Tool Call] {tool_name}")
            print(f"  Args: {json.dumps(tool_args, indent=2)[:300]}...")

            if tool_name in tools_dict:
                try:
                    result = tools_dict[tool_name]._run(**tool_args)
                    print(f"  Result: {result[:500]}...")
                except Exception as e:
                    result = json.dumps({"error": str(e)})
                    print(f"  Error: {e}")
            else:
                result = json.dumps({"error": f"Unknown tool: {tool_name}"})

            messages.append(ToolMessage(content=result, tool_call_id=tool_id))

            if tool_name == "submit_validation_result":
                try:
                    result_data = json.loads(result)
                    if result_data.get("status") == "complete":
                        print("\n[Validation result submitted successfully]")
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
# TASK GENERATOR
# =============================================================================
def get_validator_task(analyzer_result: dict) -> str:
    """Generate validator task from analyzer result."""
    finding = analyzer_result.get('finding', {})
    request = analyzer_result.get('request', {})
    vuln_location = analyzer_result.get('vulnerability_location', {})

    return f"""Validate this security finding by testing against the live application.

## FINDING DETAILS

Vulnerability Type: {finding.get('vulnerability', 'Unknown')}
Severity: {finding.get('severity', 'Unknown')}
Summary: {finding.get('summary', '')}
Implication: {finding.get('implication', '')}

## REQUEST INFO

Method: {request.get('method', 'Unknown')}
Endpoint: {request.get('endpoint', 'Unknown')}
Host: {request.get('host', 'Unknown')}

## VULNERABILITY LOCATION

File: {vuln_location.get('file', '')}
Function: {vuln_location.get('function_name', '')}
Line: {vuln_location.get('line_number', '')}
User Input: {vuln_location.get('user_input', '')}
Sink: {vuln_location.get('sink', '')}

## INSTRUCTIONS

1. Get the raw HTTP request from CSV using get_finding_from_csv with vulnerability_type="{finding.get('vulnerability', '')}" and endpoint="{request.get('endpoint', '')}"
2. Parse the raw request
3. Get validation payloads for "{finding.get('vulnerability', '')}"
4. Inject payloads and send requests to test exploitation
5. Verify results and submit your validation finding

Determine if this is a TRUE_POSITIVE (exploitable) or FALSE_POSITIVE (not exploitable)."""


# =============================================================================
# MAIN
# =============================================================================
def parse_args():
    """Parse command line arguments."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Security Vulnerability Validator - LangChain Version",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python agent_validator_langchain.py --analyzer-result result.json --csv findings.csv
  python agent_validator_langchain.py --analyzer-result - --csv findings.csv  # stdin
        """,
    )
    parser.add_argument(
        "--analyzer-result", "-a",
        required=True,
        help="Path to JSON file with analyzer result, or '-' to read from stdin",
    )
    parser.add_argument(
        "--csv", "-c",
        required=True,
        help="Path to findings.csv with raw HTTP requests",
    )
    return parser.parse_args()


def load_analyzer_result_from_file(source: str) -> dict:
    """Load analyzer result from file or stdin."""
    if source == "-":
        content = sys.stdin.read()
    else:
        path = Path(source)
        if not path.exists():
            print(f"Error: Analyzer result file not found: {path}")
            sys.exit(1)
        content = path.read_text(encoding="utf-8")

    try:
        return json.loads(content)
    except json.JSONDecodeError:
        print(f"Error: Could not parse analyzer result as JSON")
        sys.exit(1)


def run(analyzer_result: dict, csv_file: Path) -> dict:
    """
    Core validator logic. Can be called programmatically by orchestrator.

    Args:
        analyzer_result: Result dict from analyzer agent (or loaded from file)
        csv_file: Path to findings.csv with raw HTTP requests

    Returns:
        dict with validation results (TRUE_POSITIVE/FALSE_POSITIVE/INCONCLUSIVE)
    """
    global CSV_FILE_PATH

    CSV_FILE_PATH = csv_file.resolve()
    if not CSV_FILE_PATH.exists():
        return {"status": "failed", "error": f"CSV file not found: {CSV_FILE_PATH}"}

    if analyzer_result.get("status") == "failed":
        return {"status": "failed", "error": "Analyzer result indicates failure", "analyzer_result": analyzer_result}

    logger = OutputLogger(LOG_FILE)
    sys.stdout = logger

    try:
        print(f"--- LangChain Vulnerability Validator Started: {datetime.now()} ---")
        print(f"CSV File: {CSV_FILE_PATH}")
        print(f"Vulnerability: {analyzer_result.get('finding', {}).get('vulnerability', 'Unknown')}")
        print(f"Endpoint: {analyzer_result.get('request', {}).get('endpoint', 'Unknown')}")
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
            GetFindingFromCSVTool(),
            ParseRawRequestTool(),
            GetValidationPayloadsTool(),
            InjectPayloadTool(),
            SendRequestTool(),
            VerifyExploitationTool(),
            # Authentication tools
            GetAuthTemplateTool(),
            RegisterUserTool(),
            LoginUserTool(),
            UpdateRequestWithTokenTool(),
            # Final submission
            SubmitValidationResultTool(),
        ]

        print("\n" + "=" * 80)
        print("LANGCHAIN VALIDATOR: Testing vulnerability...")
        print("=" * 80)

        validator_task = get_validator_task(analyzer_result)

        try:
            validation_result = run_agent(llm, tools, validator_task, max_iterations=25)
            print(f"\nValidation Result: {json.dumps(validation_result, indent=2)}")

        except Exception as e:
            print(f"\n[AGENT ERROR] {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()
            validation_result = {
                "status": "error",
                "validation_result": "INCONCLUSIVE",
                "error": str(e),
                "token_usage": {"input_tokens": 0, "output_tokens": 0},
            }

        print("\n" + "=" * 80)
        print("FINAL VALIDATION RESULT")
        print("=" * 80)

        final_result = {
            "status": validation_result.get("status", "partial"),
            "finding": analyzer_result.get("finding", {}),
            "request": analyzer_result.get("request", {}),
            "vulnerability_location": analyzer_result.get("vulnerability_location", {}),
            "validation": {
                "result": validation_result.get("validation_result", "INCONCLUSIVE"),
                "confidence": validation_result.get("confidence", "LOW"),
                "evidence": validation_result.get("evidence", ""),
                "payloads_tested": validation_result.get("payloads_tested", []),
                "successful_payload": validation_result.get("successful_payload", ""),
                "request_sent": validation_result.get("request_sent", {}),
                "response_received": validation_result.get("response_received", {}),
            },
            "token_usage": validation_result.get("token_usage", {"input_tokens": 0, "output_tokens": 0}),
        }
        print(json.dumps(final_result, indent=2))

        output_file = OUTPUT_DIR / f"langchain_validator_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        output_file.write_text(json.dumps(final_result, indent=2), encoding="utf-8")
        print(f"\nResult saved to: {output_file}")

        return final_result

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


def main():
    """CLI entry point - parses args and calls run()"""
    args = parse_args()

    # Load analyzer result from file
    analyzer_result = load_analyzer_result_from_file(args.analyzer_result)

    result = run(
        analyzer_result=analyzer_result,
        csv_file=Path(args.csv),
    )

    return result


if __name__ == "__main__":
    main()
