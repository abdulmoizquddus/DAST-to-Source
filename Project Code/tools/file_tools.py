"""
File system tools for reading source files and listing directories.
"""
from pathlib import Path

from smolagents import tool
from . import config


@tool
def read_code_file(file_path: str, max_lines: int = 500, offset: int = 0) -> dict:
    """
    Read a source file from the project codebase.
    Use this to read routing files and handler code.

    IMPORTANT: Use appropriate max_lines values:
    - Routing files: max_lines=5000 (they can be very large)
    - Handler files: max_lines=3000
    - If file is truncated, call again with higher max_lines or use offset for chunking

    Args:
        file_path (str): Relative path to the file within the codebase.
        max_lines (int): Maximum number of lines to read (default 500, use higher for routing files).
        offset (int): Line number to start reading from (0-indexed, for chunked reading).

    Returns:
        dict: Contains file content, line count, truncated flag, and status.
    """
    if config.CODEBASE_PATH is None:
        return {"error": "Codebase path not configured. Pass --codebase argument."}

    if Path(file_path).is_absolute():
        full_path = Path(file_path)
    else:
        full_path = config.CODEBASE_PATH / file_path

    if not full_path.exists():
        # Common source file extensions to try
        extensions = ['.ts', '.js', '.tsx', '.jsx', '.py', '.java', '.php', '.rb', '.go', '.cs']

        possible_paths = [
            config.CODEBASE_PATH / file_path,
            config.CODEBASE_PATH / file_path.lstrip("/"),
            config.CODEBASE_PATH / file_path.lstrip("./"),
        ]

        # Also try adding extensions if file has no extension
        base_path = config.CODEBASE_PATH / file_path.lstrip("./")
        if not base_path.suffix:  # No extension in the path
            for ext in extensions:
                possible_paths.append(Path(str(base_path) + ext))

        for p in possible_paths:
            if p.exists():
                full_path = p
                break
        else:
            return {"error": f"File not found: {file_path}", "searched_paths": [str(p) for p in possible_paths]}

    if not full_path.is_file():
        return {"error": f"Not a file: {file_path}"}

    try:
        full_path.resolve().relative_to(config.CODEBASE_PATH.resolve())
    except ValueError:
        return {"error": "Access denied: file is outside codebase directory"}

    try:
        with full_path.open("r", encoding="utf-8", errors="ignore") as f:
            all_lines = f.readlines()

        total_lines = len(all_lines)
        start = offset
        end = min(offset + max_lines, total_lines)
        lines = [line.rstrip("\n") for line in all_lines[start:end]]

        return {
            "file_path": str(full_path.relative_to(config.CODEBASE_PATH)),
            "content": "\n".join(lines),
            "lines_read": len(lines),
            "total_lines": total_lines,
            "offset": offset,
            "truncated": end < total_lines,
        }
    except Exception as e:
        return {"error": f"Failed to read file: {e}"}


@tool
def list_files_in_directory(directory: str = "") -> dict:
    """
    List files in a directory of the codebase.
    Useful for exploring project structure to find routing files or handlers.

    Args:
        directory (str): Relative directory path within the codebase (empty for root).

    Returns:
        dict: List of files and subdirectories.
    """
    if config.CODEBASE_PATH is None:
        return {"error": "Codebase path not configured"}

    target_dir = config.CODEBASE_PATH / directory if directory else config.CODEBASE_PATH

    if not target_dir.exists():
        return {"error": f"Directory not found: {directory}"}

    if not target_dir.is_dir():
        return {"error": f"Not a directory: {directory}"}

    try:
        items = list(target_dir.iterdir())
        files = []
        directories = []

        for item in sorted(items):
            rel_path = str(item.relative_to(config.CODEBASE_PATH))
            if item.is_file():
                files.append({"name": item.name, "path": rel_path})
            elif item.is_dir() and not item.name.startswith('.'):
                directories.append({"name": item.name, "path": rel_path})

        return {
            "directory": directory or ".",
            "files": files[:50],  # Limit
            "subdirectories": directories[:20],  # Limit
        }
    except Exception as e:
        return {"error": f"Failed to list directory: {e}"}
