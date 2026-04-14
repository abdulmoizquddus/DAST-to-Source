# Output Formatter

## Purpose
Format the security tracer results into a consistent structure for output.

## When to Load
Load at the END of the tracing pipeline, after vulnerability has been located.

## Output Structure

### Success
status, finding (vulnerability, severity, application), request (method, endpoint, host), trace (routing_file, handler_file), vulnerability_location (file, line_number, vulnerable_code, user_input, sink, why_vulnerable)

### Partial
Same as success but with notes array explaining what was not found.

### Failed
status, finding, request, failure (stage, reason, attempted)

## Rules

### MUST DO
- All strings must be single-line (no newlines)
- line_number must be an integer
- Truncate long strings
- Include status field

### MUST NOT DO
- No multi-line strings (causes syntax errors)
- No fabricated data
- No triple quotes in output
- No newline characters in strings

## Validation
- vulnerable_code must exist in the handler file
- line_number must be valid for the file
- Vulnerability type must match what was found

Use status="partial" if validation fails rather than fabricating data.
