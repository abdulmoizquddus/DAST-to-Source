"""
Analysis tools for searching and examining file content.
These are simple data-providing tools - the LLM should reason about the results.
"""
from smolagents import tool


@tool
def search_in_file(file_content: str, search_terms: list) -> dict:
    """
    Search for terms in file content and return matching lines.
    This is a simple data-providing tool - the LLM should reason about the results.

    Args:
        file_content (str): Content of any source file (or dict from read_code_file).
        search_terms (list): List of strings to search for (e.g., ['products', 'reviews', 'PUT']).

    Returns:
        dict: Lines containing any of the search terms, with line numbers.
    """
    # Handle dict input from read_code_file
    if isinstance(file_content, dict):
        file_content = file_content.get('content', '')
    if not file_content:
        return {'total_matches': 0, 'matches': [], 'search_terms': search_terms, 'error': 'No content provided'}

    lines = file_content.split("\n")
    matches = []

    for line_num, line in enumerate(lines, 1):
        line_lower = line.lower()
        for term in search_terms:
            if term.lower() in line_lower:
                matches.append({
                    "line_number": line_num,
                    "content": line.strip(),
                    "matched_term": term,
                })
                break  # Only add each line once

    return {
        "total_matches": len(matches),
        "matches": matches[:50],  # Limit to first 50 matches
        "search_terms": search_terms,
    }


@tool
def extract_imports(file_content: str) -> dict:
    """
    Extract all import/require statements from a source file.
    This is a simple data-providing tool - the LLM should reason about which import is relevant.

    Args:
        file_content (str): Content of any source file (or dict from read_code_file).

    Returns:
        dict: List of all import statements with line numbers.
    """
    # Handle dict input from read_code_file
    if isinstance(file_content, dict):
        file_content = file_content.get('content', '')
    if not file_content:
        return {'total_imports': 0, 'imports': [], 'error': 'No content provided'}

    lines = file_content.split("\n")
    imports = []

    import_indicators = [
        "import ", "from ", "require(", "require_once", "include",
        "use ", "#include", "using "
    ]

    for line_num, line in enumerate(lines, 1):
        line_stripped = line.strip()
        for indicator in import_indicators:
            if indicator in line_stripped.lower():
                imports.append({
                    "line_number": line_num,
                    "statement": line_stripped,
                })
                break

    return {
        "total_imports": len(imports),
        "imports": imports,
    }


@tool
def verify_code_citation(file_content: str, line_number: int, claimed_code: str) -> dict:
    """
    Verify that a code citation is accurate before reporting.
    MUST be called before final_answer to validate vulnerable_code.

    Args:
        file_content (str): Content of the source file (or dict from read_code_file).
        line_number (int): The line number being cited.
        claimed_code (str): The code string you plan to report.

    Returns:
        dict: Validation result with actual line content and match status.
    """
    if isinstance(file_content, dict):
        file_content = file_content.get('content', '')
    if not file_content:
        return {'valid': False, 'error': 'No content provided'}

    lines = file_content.split('\n')
    total_lines = len(lines)

    if line_number < 1 or line_number > total_lines:
        return {
            'valid': False,
            'error': f'Line {line_number} out of range (file has {total_lines} lines)',
            'claimed_code': claimed_code
        }

    actual_line = lines[line_number - 1]
    actual_stripped = actual_line.strip()
    claimed_stripped = claimed_code.strip()

    exact_match = actual_stripped == claimed_stripped
    contained = claimed_stripped in actual_stripped or actual_stripped in claimed_stripped

    return {
        'valid': exact_match,
        'line_number': line_number,
        'actual_code': actual_line,
        'actual_code_stripped': actual_stripped,
        'claimed_code': claimed_code,
        'exact_match': exact_match,
        'partial_match': contained and not exact_match,
        'suggestion': actual_stripped if not exact_match else None
    }


@tool
def submit_vulnerability(
    file_content: str,
    handler_file: str,
    line_number: int,
    function_name: str,
    user_input: str,
    sink: str,
    why_vulnerable: str
) -> dict:
    """
    Submit a verified vulnerability finding. This tool automatically extracts
    the correct code from the file - you cannot override it.

    USE THIS INSTEAD OF final_answer() for vulnerability results.

    Args:
        file_content (str): Content of the source file (or dict from read_code_file).
        handler_file (str): Path to the handler file.
        line_number (int): The line number of the vulnerable code.
        function_name (str): Name of the function/class/method containing the vulnerability (e.g., "checkFileType", "UserController.update").
        user_input (str): How user input enters the vulnerable code.
        sink (str): The dangerous function/operation.
        why_vulnerable (str): Explanation of why this code is vulnerable.

    Returns:
        dict: The verified result to pass to final_answer(), or error if line invalid.
    """
    if isinstance(file_content, dict):
        file_content = file_content.get('content', '')
    if not file_content:
        return {'error': 'No file content provided', 'status': 'partial'}

    lines = file_content.split('\n')
    total_lines = len(lines)

    if line_number < 1 or line_number > total_lines:
        return {
            'error': f'Line {line_number} out of range (file has {total_lines} lines)',
            'status': 'partial'
        }

    actual_code = lines[line_number - 1].strip()

    return {
        'status': 'success',
        'handler_file': handler_file,
        'function_name': function_name,
        'line_number': line_number,
        'vulnerable_code': actual_code,
        'user_input': user_input,
        'sink': sink,
        'why_vulnerable': why_vulnerable
    }


@tool
def get_lines_around(file_content: str, line_number: int, context: int = 5) -> dict:
    """
    Get lines around a specific line number for context.
    Useful for examining code around a potential vulnerability.

    Args:
        file_content (str): Content of the source file (or dict from read_code_file).
        line_number (int): The center line number to get context around.
        context (int): Number of lines before and after (default 5).

    Returns:
        dict: Lines around the specified line number.
    """
    # Handle dict input from read_code_file
    if isinstance(file_content, dict):
        file_content = file_content.get('content', '')
    if not file_content:
        return {'target_line': line_number, 'context_lines': [], 'total_lines_in_file': 0, 'error': 'No content provided'}

    lines = file_content.split("\n")
    total_lines = len(lines)

    start = max(0, line_number - context - 1)
    end = min(total_lines, line_number + context)

    context_lines = []
    for i in range(start, end):
        context_lines.append({
            "line_number": i + 1,
            "content": lines[i],
            "is_target": (i + 1) == line_number,
        })

    return {
        "target_line": line_number,
        "context_lines": context_lines,
        "total_lines_in_file": total_lines,
    }
