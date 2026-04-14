# Security Tracer Router

## Purpose
Orchestrate the security tracing pipeline by coordinating the specialized skills.

## When to Load
Load this skill FIRST when starting any security tracing task.

## Skills Managed
1. dast-findings - Extract and normalize security findings
2. routing-tracer - Trace endpoints to handler files
3. vulnerability-analyzer - Locate vulnerability in source code
4. output-formatter - Format results for output

## Pre-Flight Checklist
- PROJECT_NAME is set
- Required tools are available
- Codebase path is accessible

## Key Names

### Finding keys (from read_findings_from_csv)
- finding['index']
- finding['observation'] (vulnerability type)
- finding['severity']
- finding['application']
- finding['summary']
- finding['implication']
- finding['recommendation']

### DAST request keys (from extract_dast_request)
- dast_request['method']
- dast_request['endpoint']
- dast_request['host']

## Execution Flow
1. Extract findings using dast-findings skill
2. Trace to handler using routing-tracer skill
3. Analyze vulnerability using vulnerability-analyzer skill
4. Format output using output-formatter skill

## Rules
- All data comes from tools at runtime
- Never hardcode values
- Report failures accurately
- Use partial status when uncertain
