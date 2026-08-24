"""
High-level workflow tools that combine multiple operations.
These tools encapsulate common multi-step operations.
"""
from smolagents import tool
from . import config


@tool
def extract_dast_finding_details(finding_index: int = 0) -> dict:
    """
    Extract complete details from a DAST finding including parsed request info.

    Args:
        finding_index (int): Index of the finding to extract (default 0 for first).

    Returns:
        dict: Complete finding details with vulnerability info and request details.
    """
    from .dast_tools import read_findings_from_csv, extract_dast_request

    findings = read_findings_from_csv()
    if not findings or finding_index >= len(findings):
        return {"error": f"Finding at index {finding_index} not found"}

    finding = findings[finding_index]
    request_info = extract_dast_request(finding)

    return {
        "vulnerability": finding.get('observation', ''),
        "severity": finding.get('severity', ''),
        "summary": finding.get('summary', ''),
        "implication": finding.get('implication', ''),
        "recommendation": finding.get('recommendation', ''),
        "method": request_info.get('method', ''),
        "endpoint": request_info.get('endpoint', ''),
        "host": request_info.get('host', ''),
    }


@tool
def search_route_in_project(project_name: str, endpoint: str, method: str) -> dict:
    """
    Search for a route definition across all routing files in a project.
    Automatically uses the project's routing style for framework-specific matching.

    Args:
        project_name (str): Name of the project in the AST database.
        endpoint (str): The endpoint path to find (e.g., '/rest/products/6/reviews').
        method (str): HTTP method (e.g., 'GET', 'POST', 'PUT').

    Returns:
        dict: Contains routing_file, route_definition, handler_name, and file content.
    """
    from .ast_tools import get_project_metadata
    from .file_tools import read_code_file
    from .route_tools import find_route_in_file, detect_routing_style

    # Get routing files and routing style from project metadata
    metadata = get_project_metadata(project_name)
    routing_files = metadata.get('routing_files', [])
    routing_style = metadata.get('routing_style', None)

    if not routing_files:
        return {
            "found": False,
            "error": "No routing files found in project metadata",
            "routing_files": [],
            "routing_style": routing_style
        }

    # Search each routing file
    for routing_file in routing_files:
        file_result = read_code_file(routing_file, max_lines=5000)

        if 'error' in file_result:
            continue

        content = file_result['content']

        # Auto-detect routing style if not provided in metadata
        effective_style = routing_style
        if not effective_style:
            detection = detect_routing_style(content)
            if detection.get('detected'):
                effective_style = detection['primary']

        # Use framework-aware route finding
        route_result = find_route_in_file(content, endpoint, method, effective_style)

        if route_result['total_matches'] > 0:
            matches = route_result['matches']
            handler_name = None

            # Prioritize method-specific routes over middleware (.use/.all)
            # First, try to find handler from a method-specific route (get/post/put/delete/patch)
            method_lower = method.lower()
            for match in matches:
                content_lower = match.get('content', '').lower()
                # Check if this is a method-specific route (not .use or .all)
                if f'.{method_lower}(' in content_lower:
                    if match.get('handler_name'):
                        handler_name = match['handler_name']
                        break

            # Fallback: extract handler name from first match that has one
            if not handler_name:
                for match in matches:
                    if match.get('handler_name'):
                        handler_name = match['handler_name']
                        break

            return {
                "found": True,
                "routing_file": routing_file,
                "routing_style": effective_style,
                "route_matches": matches,
                "handler_name": handler_name,
                "file_content": content,
                "searched_files": routing_files
            }

    return {
        "found": False,
        "error": "Route not found in any routing file",
        "searched_files": routing_files,
        "routing_style": routing_style
    }


@tool
def locate_handler_file(handler_name: str, project_name: str, routing_file_content: str = None, routing_style: str = None) -> dict:
    """
    Find the file where a handler function is defined.
    First checks AST database, then falls back to import analysis.
    Supports multiple languages based on routing_style.

    Args:
        handler_name (str): Name of the handler function.
        project_name (str): Name of the project in the AST database.
        routing_file_content (str): Optional content of routing file to search imports.
        routing_style (str): Optional framework hint (e.g., 'express', 'flask', 'django').

    Returns:
        dict: Contains handler_file path and how it was found.
    """
    from .ast_tools import find_definition, get_project_metadata
    from .route_tools import extract_handler_file_from_imports

    # Handle dict input (from read_code_file) - extract content string
    if isinstance(routing_file_content, dict):
        routing_file_content = routing_file_content.get('content', '')

    if not handler_name:
        return {
            "found": False,
            "error": "No handler name provided"
        }

    # Get routing style from metadata if not provided
    effective_style = routing_style
    if not effective_style and project_name:
        metadata = get_project_metadata(project_name)
        effective_style = metadata.get('routing_style')

    # Try AST database first
    definition = find_definition(handler_name, project_name)

    if definition and 'file' in definition:
        return {
            "found": True,
            "handler_name": handler_name,
            "handler_file": definition['file'],
            "source": "ast_database",
            "definition": definition
        }

    # Fall back to import analysis with framework-aware patterns
    if routing_file_content:
        import_result = extract_handler_file_from_imports(
            routing_file_content,
            handler_name,
            effective_style
        )

        if import_result.get('found'):
            return {
                "found": True,
                "handler_name": handler_name,
                "handler_file": import_result['file_path'],
                "source": "import_analysis",
                "import_statement": import_result.get('import_statement', ''),
                "routing_style": effective_style
            }

    return {
        "found": False,
        "handler_name": handler_name,
        "error": "Handler not found in AST database or imports"
    }
