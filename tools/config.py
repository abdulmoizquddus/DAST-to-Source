"""
Shared configuration for agent tools.
These values are set at runtime by the main script.
"""
from pathlib import Path

# Runtime configuration (set by main script)
SKILLS_DIR: Path = None
CSV_FILE: Path = None
CODEBASE_PATH: Path = None
DB_DIR: Path = None
QUERY_SCRIPT: Path = None


def configure(skills_dir: Path = None, csv_file: Path = None,
              codebase_path: Path = None, db_dir: Path = None,
              query_script: Path = None):
    """Configure the tools with runtime paths."""
    global SKILLS_DIR, CSV_FILE, CODEBASE_PATH, DB_DIR, QUERY_SCRIPT

    if skills_dir is not None:
        SKILLS_DIR = skills_dir
    if csv_file is not None:
        CSV_FILE = csv_file
    if codebase_path is not None:
        CODEBASE_PATH = codebase_path
    if db_dir is not None:
        DB_DIR = db_dir
    if query_script is not None:
        QUERY_SCRIPT = query_script
