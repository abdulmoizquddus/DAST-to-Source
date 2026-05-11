"""
Validator Agent - Validates security findings against live applications.
Takes findings from CSV and attempts to exploit vulnerabilities to determine TP/FP.
"""
import os
import json
import sys
import re
import argparse
import boto3
from botocore.config import Config
from smolagents import CodeAgent, tool
from smolagents.models import Model, ChatMessage
from datetime import datetime

# 1. FORCE THE COLORS
os.environ["FORCE_COLOR"] = "1"

# 2. Setup Output
output_dir = "Filebase"
os.makedirs(output_dir, exist_ok=True)
log_filename = os.path.join(output_dir, f"validator_run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")


# 3. The "Format-Preserving" Tee
class OutputLogger:
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.log_file = open(filename, "w", encoding="utf-8")
        self.ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

    def write(self, message):
        try:
            self.terminal.write(message)
        except UnicodeEncodeError:
            self.terminal.write(message.encode('utf-8', errors='replace').decode('utf-8'))
        self.log_file.write(self.ansi_escape.sub('', message))

    def flush(self):
        self.terminal.flush()
        self.log_file.flush()


logger = OutputLogger(log_filename)
sys.stdout = logger


# AWS/Bedrock Configuration
PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"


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


# Import tools from Tools package
from Tools import config
from Tools.validator_tools import (
    parse_raw_http_request,
    get_validation_payloads,
    send_validation_request,
    inject_payload_into_body,
    verify_exploitation,
    validate_stored_xss,
)
from Tools.dast_tools import read_findings_from_csv, extract_dast_request


@tool
def read_text_file(path: str, start_line: int = 1, num_lines: int = 200) -> str:
    """
    Read a slice of a text file.

    Args:
        path (str): File to read.
        start_line (int): 1-based line number to begin at.
        num_lines (int): Maximum number of lines to return.

    Returns:
        str: Requested file segment.
    """
    if not os.path.isfile(path) or num_lines <= 0:
        return ""

    safe_start = max(1, start_line)
    max_lines = min(1000, num_lines)
    collected = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            for idx, line in enumerate(handle, start=1):
                if idx < safe_start:
                    continue
                collected.append(line.rstrip("\n"))
                if len(collected) >= max_lines:
                    break
    except OSError:
        return ""

    return "\n".join(collected)


@tool
def save_validation_result(
    finding_index: int,
    vulnerability_type: str,
    validation_result: str,
    confidence: str,
    evidence: str,
    payload_used: str,
    request_details: dict,
    response_details: dict,
) -> str:
    """
    Save the validation result to a JSON file.

    Args:
        finding_index (int): Index of the finding from CSV.
        vulnerability_type (str): Type of vulnerability validated.
        validation_result (str): TRUE_POSITIVE, FALSE_POSITIVE, or INCONCLUSIVE.
        confidence (str): HIGH, MEDIUM, or LOW.
        evidence (str): Evidence supporting the determination.
        payload_used (str): The payload that was used for validation.
        request_details (dict): Details of the request sent.
        response_details (dict): Details of the response received.

    Returns:
        str: Path to saved result file.
    """
    result = {
        "timestamp": datetime.now().isoformat(),
        "finding_index": finding_index,
        "vulnerability_type": vulnerability_type,
        "validation_result": validation_result,
        "confidence": confidence,
        "evidence": evidence,
        "payload_used": payload_used,
        "request_details": request_details,
        "response_details": response_details,
    }

    filename = os.path.join(
        output_dir,
        f"validation_result_{finding_index}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    )

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, default=str)

    return f"Result saved to: {filename}"


def main():
    parser = argparse.ArgumentParser(description="Validator Agent - Validate security findings")
    parser.add_argument("--csv", required=True, help="Path to findings CSV file")
    parser.add_argument("--finding-index", type=int, help="Specific finding index to validate (optional)")
    parser.add_argument("--target-host", help="Override target host (e.g., 127.0.0.1:3000)")
    args = parser.parse_args()

    config.configure(csv_file=args.csv)

    model = BedrockModel()

    agent = CodeAgent(
        tools=[
            read_findings_from_csv,
            extract_dast_request,
            parse_raw_http_request,
            get_validation_payloads,
            send_validation_request,
            inject_payload_into_body,
            verify_exploitation,
            validate_stored_xss,
            read_text_file,
            save_validation_result,
        ],
        model=model,
        additional_authorized_imports=["os", "re", "json", "collections"],
        executor_kwargs={"timeout_seconds": 900},
    )

    finding_filter = ""
    if args.finding_index:
        finding_filter = f"Only validate finding at index {args.finding_index}."

    host_override = ""
    if args.target_host:
        host_override = f"Use target host '{args.target_host}' instead of the host in the CSV."

    task = f"""
You are a vulnerability validation agent. Your job is to take security findings from a CSV file
and validate them against a live application to determine if they are True Positives (TP) or False Positives (FP).

{finding_filter}
{host_override}

## Your Tools:
- read_findings_from_csv: Read all findings from the configured CSV file
- extract_dast_request: Extract HTTP request details from a finding
- parse_raw_http_request: Parse raw HTTP request string into structured components
- get_validation_payloads: Get appropriate payloads for a vulnerability type
- send_validation_request: Send HTTP request to the target application
- inject_payload_into_body: Inject payload into request body parameter
- verify_exploitation: Check if exploitation was successful
- validate_stored_xss: Complete Stored XSS validation workflow
- save_validation_result: Save validation results to JSON file

## Validation Process:

1. **Read Findings**: Use read_findings_from_csv() to get all findings from the CSV.

2. **For Each Finding**:
   a. Extract the vulnerability type from 'observation' field
   b. Get the raw HTTP request from the 'comment' field
   c. Parse the raw request using parse_raw_http_request()
   d. Get validation payloads using get_validation_payloads(vulnerability_type)

3. **Exploit Attempt**:
   a. Identify the vulnerable parameter (look at the request body)
   b. For Stored XSS: Use validate_stored_xss() which handles the full workflow
   c. For other vulnerabilities:
      - Inject payload using inject_payload_into_body()
      - Send request using send_validation_request()
      - Verify using verify_exploitation()

4. **Determine Result**:
   - TRUE_POSITIVE: Payload executed/reflected without sanitization
   - FALSE_POSITIVE: Payload was sanitized/escaped
   - INCONCLUSIVE: Could not determine (connection issues, etc.)

5. **Save Results**: Use save_validation_result() to save each validation result.

## Important Notes:
- The CSV has a 'Comment' field containing the full raw HTTP request including headers and body
- For Stored XSS, you need to: 1) Send payload, 2) Retrieve stored data, 3) Check if payload renders
- Use the marker UUID from payloads to verify your specific payload
- Always try multiple payloads if the first doesn't work
- Be careful with authentication - preserve Authorization headers and cookies

## CRITICAL - Field Names (all lowercase):
The read_findings_from_csv() tool returns findings with these LOWERCASE keys:
- finding['index'] - NOT 'Index'
- finding['observation'] - NOT 'Observation' (this is the vulnerability type)
- finding['severity'] - NOT 'Severity'
- finding['summary'] - NOT 'Summary'
- finding['comment'] - NOT 'Comment' (contains raw HTTP request)
- finding['metadata'] - NOT 'Metadata'

The get_validation_payloads() tool returns:
- result['payloads'] - list of payload strings
- result['marker_uuid'] - the UUID marker string
- result['vulnerability_type'] - matched vulnerability type

The parse_raw_http_request() tool returns:
- result['method'], result['url'], result['headers'], result['body'], result['parsed_body']

## Output Format:
For each finding, report:
- Finding Index
- Vulnerability Type
- Validation Result (TP/FP/INCONCLUSIVE)
- Confidence (HIGH/MEDIUM/LOW)
- Evidence (what you found)
- Payload Used

## CRITICAL - Result Determination:
You MUST check the actual validation_result returned by the tools before reporting TP/FP.
- If validation_result contains 'ERROR' or store_response['success'] is False → report as INCONCLUSIVE
- If validation_result is 'TRUE_POSITIVE' → report as TRUE_POSITIVE
- If validation_result is 'FALSE_POSITIVE' → report as FALSE_POSITIVE
- NEVER hardcode TRUE_POSITIVE - always use the actual result from the validation tools!

Example check (use this exact pattern):
```python
actual_result = validation_result.get('validation_result')
if actual_result == 'ERROR' or validation_result.get('error'):
    result_status = "INCONCLUSIVE"
    confidence = "LOW"
    evidence = validation_result.get('error', 'Connection or validation failed')
elif actual_result == 'TRUE_POSITIVE':
    result_status = "TRUE_POSITIVE"
    confidence = validation_result.get('confidence', 'MEDIUM')
    evidence = validation_result.get('evidence', '')
else:
    result_status = "FALSE_POSITIVE"
    confidence = validation_result.get('confidence', 'MEDIUM')
    evidence = validation_result.get('evidence', 'Payload was sanitized')
```

## CRITICAL - Final Answer:
Your final_answer() MUST use the computed variables (result_status, confidence, evidence), NOT hardcoded values!
Use f-strings to include the actual computed results. Example: final_answer(f"Result: {{result_status}}, Confidence: {{confidence}}")
NEVER write final_answer with hardcoded "TRUE_POSITIVE" - always reference the result_status variable!

Start by reading the findings and validating them one by one.
"""

    try:
        print(f"--- Validator Agent Started: {datetime.now()} ---")
        print(f"CSV File: {args.csv}")
        if args.finding_index:
            print(f"Validating Finding Index: {args.finding_index}")
        if args.target_host:
            print(f"Target Host Override: {args.target_host}")
        print("-" * 50)

        result = agent.run(task)
        print(f"\n--- Validation Complete ---")

    finally:
        sys.stdout = sys.__stdout__
        logger.log_file.close()


if __name__ == "__main__":
    main()
