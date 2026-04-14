# Routing Tracer

## Purpose
Trace an HTTP endpoint to its handler file by analyzing the project's routing mechanism.

## When to Load
Load after DAST findings extraction, when you have endpoint and method from the DAST finding.

## Input (from DAST Finding)
You MUST use these variables from the DAST extraction step:
- `DAST_ENDPOINT` - The URL path to trace (e.g., '/rest/products/search')
- `DAST_METHOD` - The HTTP method (e.g., 'GET', 'POST', 'PUT', 'DELETE')

Use these DAST_* variables throughout the tracing process. Do NOT hardcode endpoints.

## Tools
- `get_project_metadata(project_name)` - Get routing style and routing files
- `read_code_file(path, max_lines)` - Read source files
- `search_in_file(content, terms)` - Search for terms in file content
- `extract_imports(content)` - Extract import statements
- `tokenize_endpoint(DAST_ENDPOINT)` - Break endpoint path into search tokens
- `search_ast_with_tokens(tokens, project)` - Search AST database
- `find_definition(name, project)` - Find function/class definition

## Process

### Step 1: Get Project Metadata
Use get_project_metadata() to get routing style and routing files.

### Step 2: Read Routing File
Read the routing file(s) with sufficient max_lines (5000+ for routing files).

### Step 3: Find Route Definition
Search the routing file for route definitions matching `DAST_ENDPOINT` and `DAST_METHOD`.
Identify the handler function name from the route definition.

### Step 4: Locate Handler File
Use extract_imports() to find where the handler is imported from.
Or use find_definition() to search the AST database.

## File Reading Rules
- Routing files: max_lines=5000 minimum
- Always check if file was truncated
- Never analyze partial files

## Rules

### MUST DO
- Use `DAST_ENDPOINT` and `DAST_METHOD` variables (not hardcoded values)
- Read complete files
- Try alternatives if first attempt fails

### MUST NOT DO
- Never guess handler files
- Never hardcode endpoints or methods
- Never skip file reading
- Never analyze partial files
