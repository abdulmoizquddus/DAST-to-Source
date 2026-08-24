"""
Skill system tools for loading skill files.
"""
from smolagents import tool
from . import config


@tool
def read_skill(skill_name: str) -> dict:
    """
    Load a skill file from the skills directory.
    Skills contain instructions for how to perform specific analysis tasks.

    Args:
        skill_name (str): Name of the skill to load. Examples:
            - 'security-tracer-router' (main router - load this first)
            - 'dast-findings' (extract findings from CSV)
            - 'routing-tracer' (trace endpoints to handlers)
            - 'vulnerability-analyzer' (locate vulnerabilities in code)
            - 'output-formatter' (format final output)

    Returns:
        dict: Contains 'content' with the skill instructions, or 'error' if not found.
    """
    if config.SKILLS_DIR is None:
        return {"error": "Skills directory not configured"}

    # Handle both formats: 'skill-name' and 'skill-name/SKILL.md'
    if skill_name.endswith('.md'):
        skill_path = config.SKILLS_DIR / skill_name
    else:
        skill_path = config.SKILLS_DIR / skill_name / "SKILL.md"

    if not skill_path.exists():
        # Try alternative paths
        alternatives = [
            config.SKILLS_DIR / f"{skill_name}.md",
            config.SKILLS_DIR / skill_name / "README.md",
        ]
        for alt in alternatives:
            if alt.exists():
                skill_path = alt
                break
        else:
            available = [d.name for d in config.SKILLS_DIR.iterdir() if d.is_dir()]
            return {
                "error": f"Skill '{skill_name}' not found",
                "available_skills": available,
                "searched_path": str(skill_path),
            }

    try:
        content = skill_path.read_text(encoding="utf-8")
        return {
            "skill_name": skill_name,
            "content": content,
            "path": str(skill_path),
            "lines": len(content.splitlines()),
        }
    except Exception as e:
        return {"error": f"Failed to read skill: {e}"}
