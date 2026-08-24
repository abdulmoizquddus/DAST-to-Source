"""
Agent Tools Package
===================
Modular tools for the security code tracer agent.

Usage:
    from Tools import configure, all_tools
    from Tools import (
        read_skill,
        read_findings_from_csv,
        extract_dast_request,
        ...
    )

    # Configure paths before using tools
    configure(
        skills_dir=Path("./skills"),
        csv_file=Path("./findings.csv"),
        codebase_path=Path("./src"),
        db_dir=Path("./database"),
        query_script=Path("./database/query_ast_database.py"),
    )
"""

# Configuration
from .config import configure

# Skill tools
from .skill_tools import read_skill

# DAST findings tools
from .dast_tools import read_findings_from_csv, extract_dast_request

# AST database tools
from .ast_tools import (
    tokenize_endpoint,
    search_ast_with_tokens,
    get_project_metadata,
    find_definition,
)

# File system tools
from .file_tools import read_code_file, list_files_in_directory

# Analysis tools
from .analysis_tools import search_in_file, extract_imports, get_lines_around, verify_code_citation, submit_vulnerability

# Route matching tools
from .route_tools import find_route_in_file, extract_handler_file_from_imports, detect_routing_style

# Validator tools
from .validator_tools import (
    parse_raw_http_request,
    get_validation_payloads,
    send_validation_request,
    inject_payload_into_body,
    verify_exploitation,
    validate_stored_xss,
)

# High-level workflow tools
from .workflow_tools import (
    extract_dast_finding_details,
    search_route_in_project,
    locate_handler_file,
)


# All tools grouped for easy import
all_tools = [
    read_skill,
    # Workflow tools
    extract_dast_finding_details,
    search_route_in_project,
    locate_handler_file,
    # Individual tools
    read_findings_from_csv,
    extract_dast_request,
    tokenize_endpoint,
    search_ast_with_tokens,
    get_project_metadata,
    find_definition,
    read_code_file,
    list_files_in_directory,
    search_in_file,
    extract_imports,
    get_lines_around,
    find_route_in_file,
    extract_handler_file_from_imports,
]

# Tools for Agent 1 (Tracer)
tracer_tools = [
    read_skill,
    # High-level workflow tools (preferred)
    extract_dast_finding_details,
    search_route_in_project,
    locate_handler_file,
    # Lower-level tools (if needed)
    get_project_metadata,
    read_code_file,
    find_route_in_file,
    find_definition,
    extract_handler_file_from_imports,
]

# Tools for Agent 2 (Analyzer)
analyzer_tools = [
    read_skill,
    read_code_file,
    search_in_file,
    get_lines_around,
    submit_vulnerability,
]

# Tools for Validator Agent
validator_tools = [
    read_findings_from_csv,
    extract_dast_request,
    parse_raw_http_request,
    get_validation_payloads,
    send_validation_request,
    inject_payload_into_body,
    verify_exploitation,
    validate_stored_xss,
]

__all__ = [
    # Configuration
    "configure",
    # Tool collections
    "all_tools",
    "tracer_tools",
    "analyzer_tools",
    "validator_tools",
    # Workflow tools
    "extract_dast_finding_details",
    "search_route_in_project",
    "locate_handler_file",
    # Individual tools
    "read_skill",
    "read_findings_from_csv",
    "extract_dast_request",
    "tokenize_endpoint",
    "search_ast_with_tokens",
    "get_project_metadata",
    "find_definition",
    "read_code_file",
    "list_files_in_directory",
    "search_in_file",
    "extract_imports",
    "get_lines_around",
    "verify_code_citation",
    "submit_vulnerability",
    "find_route_in_file",
    "extract_handler_file_from_imports",
    "detect_routing_style",
    # Validator tools
    "parse_raw_http_request",
    "get_validation_payloads",
    "send_validation_request",
    "inject_payload_into_body",
    "verify_exploitation",
    "validate_stored_xss",
]
