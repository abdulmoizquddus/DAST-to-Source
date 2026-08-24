"""
Agent Tools Package
===================
Modular tools for the security analysis agents.

These functions are used by the LangChain-based agents.
The agents define their own tool classes that wrap these functions.
"""

# Configuration
from .config import configure

# Skill tools
from .skill_tools import read_skill

# DAST findings tools
from .dast_tools import read_findings_from_csv, extract_dast_request

# AST database tools
from .ast_tools import (
    get_project_metadata,
    find_definition,
)

# File system tools
from .file_tools import read_code_file

# Analysis tools
from .analysis_tools import (
    search_in_file,
    get_lines_around,
    submit_vulnerability,
)

# Route matching tools
from .route_tools import (
    find_route_in_file,
    extract_handler_file_from_imports,
    detect_routing_style,
)

__all__ = [
    # Configuration
    "configure",
    # Skill tools
    "read_skill",
    # DAST tools
    "read_findings_from_csv",
    "extract_dast_request",
    # AST tools
    "get_project_metadata",
    "find_definition",
    # File tools
    "read_code_file",
    # Analysis tools
    "search_in_file",
    "get_lines_around",
    "submit_vulnerability",
    # Route tools
    "find_route_in_file",
    "extract_handler_file_from_imports",
    "detect_routing_style",
]
