# Tracer Workflow

## Purpose
Trace a DAST finding's endpoint to its handler file in the source code.

## Supported Frameworks
The tools automatically detect and support:
- **JavaScript/Node.js**: Express.js
- **Python**: Flask, Django, FastAPI
- **Java**: Spring Boot
- **PHP**: Laravel
- **Ruby**: Ruby on Rails
- **C#**: ASP.NET Core

## Tools Available
- `extract_dast_finding_details(finding_index)` - Get complete DAST finding info
- `search_route_in_project(project_name, endpoint, method)` - Find route in routing files (auto-detects framework)
- `locate_handler_file(handler_name, project_name, routing_content)` - Find handler file
- `detect_routing_style(file_content)` - Auto-detect framework from file content

## Workflow Steps

### Step 1: Extract DAST Finding
```python
finding = extract_dast_finding_details(0)
print("Endpoint:", finding['endpoint'])
print("Method:", finding['method'])
print("Vulnerability:", finding['vulnerability'])
```

### Step 2: Search for Route
```python
route_result = search_route_in_project(PROJECT_NAME, finding['endpoint'], finding['method'])
print("Route found:", route_result['found'])
if route_result['found']:
    print("Routing file:", route_result['routing_file'])
    print("Handler name:", route_result['handler_name'])
    for match in route_result['route_matches']:
        print(f"Line {match['line_number']}: {match['content']}")
```

### Step 3: Locate Handler File
```python
if route_result['found'] and route_result['handler_name']:
    handler_result = locate_handler_file(
        route_result['handler_name'],
        PROJECT_NAME,
        route_result.get('file_content')
    )
    print("Handler file:", handler_result.get('handler_file'))
```

### Step 4: Output Result
```python
final_answer({
    "status": "success" if handler_result.get('found') else "partial",
    "finding": {
        "vulnerability": finding['vulnerability'],
        "severity": finding['severity'],
        "summary": finding['summary'],
        "implication": finding['implication'],
        "recommendation": finding['recommendation']
    },
    "request": {
        "method": finding['method'],
        "endpoint": finding['endpoint'],
        "host": finding['host']
    },
    "routing_file": route_result.get('routing_file', 'Not found'),
    "route_definition": [m['content'] for m in route_result.get('route_matches', [])],
    "handler_name": route_result.get('handler_name', 'Not extracted'),
    "handler_file": handler_result.get('handler_file', 'Not found')
})
```

## Rules
- Always use the workflow tools - they handle the complex logic
- Print intermediate results to show progress
- Use the finding data directly in final_answer - don't hardcode values
