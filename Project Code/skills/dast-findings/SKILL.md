# DAST Findings Extractor

## Purpose
Extract security findings from data source and normalize them for downstream analysis.

## When to Load
Load at the START of any security tracing task, before routing analysis.

## Tools
- `read_findings_from_csv()` - Get findings from CSV
- `extract_dast_request(finding)` - Extract HTTP request details from a finding

## Process

### Step 1: Load Findings
Use read_findings_from_csv() to get findings. Check for errors.

### Step 2: Select Finding
Access the first finding from the list.

### Step 3: Extract Request Details
Use extract_dast_request(finding) to get method, endpoint, host, etc.

### Step 4: Store in Variables
Store ALL extracted values in these specific variables for later use:

```python
# From finding
DAST_VULNERABILITY = finding['observation']
DAST_SEVERITY = finding['severity']
DAST_SUMMARY = finding['summary']
DAST_IMPLICATION = finding['implication']
DAST_RECOMMENDATION = finding['recommendation']

# From request extraction
DAST_METHOD = request_info['method']
DAST_ENDPOINT = request_info['endpoint']
DAST_HOST = request_info['host']
DAST_QUERY_PARAMS = request_info['query_params']
```

These variables MUST be used throughout the tracing process and for final output verification.

### Step 5: Handle Errors
If data is missing, report it. Never fabricate data.

## Output Variables

After extraction, these variables are available for the routing tracer:
- `DAST_METHOD` - HTTP method (GET, POST, etc.)
- `DAST_ENDPOINT` - URL path to trace
- `DAST_VULNERABILITY` - Type of vulnerability found
- `DAST_SEVERITY` - Severity level
- `DAST_SUMMARY` - Summary of the finding
- `DAST_IMPLICATION` - Security implication
- `DAST_RECOMMENDATION` - Recommended fix

## Rules

### MUST DO
- Always use tools
- Store values in DAST_* variables
- Check for errors
- Use these variables for final output

### MUST NOT DO
- Never hardcode values
- Never assume field names
- Never skip error checking
- Never fabricate missing data
