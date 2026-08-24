"""
Security Analysis Pipeline Runner
==================================
Runs the full security analysis pipeline:
Parser -> Tracer -> Analyzer -> Validator

Usage:
    python main.py -b ./codebase -p project -c findings.csv
    python main.py -b ./codebase -p project -c findings.csv --skip-parser
    python main.py -b ./codebase -p project -c findings.csv --skip-validator
"""
#branch test comment
import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

# Add parent directory to path for imports
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Import agent run functions
from agents.agent_parser_langchain import run as run_parser
from agents.agent_tracer_langchain import run as run_tracer
from agents.agent_vuln_analyzer_langchain import run as run_analyzer
from agents.agent_validator_langchain import run as run_validator


# Output directory for combined results
OUTPUT_DIR = BASE_DIR / "filebase"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Security Analysis Pipeline Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full pipeline
  python main.py -b ./src -p myapp -c findings.csv

  # Skip parser (if already parsed)
  python main.py -b ./src -p myapp -c findings.csv --skip-parser

  # Skip validator (if no live app available)
  python main.py -b ./src -p myapp -c findings.csv --skip-validator

  # Force re-parse existing project
  python main.py -b ./src -p myapp -c findings.csv --force
        """,
    )
    parser.add_argument(
        "-b", "--codebase",
        required=True,
        help="Path to the source codebase",
    )
    parser.add_argument(
        "-p", "--project",
        required=True,
        help="Project name for the database",
    )
    parser.add_argument(
        "-c", "--csv",
        required=True,
        help="Path to CSV file containing DAST findings",
    )
    parser.add_argument(
        "--skip-parser",
        action="store_true",
        help="Skip the parser step (use if project is already parsed)",
    )
    parser.add_argument(
        "--skip-validator",
        action="store_true",
        help="Skip the validator step (use if no live app is available)",
    )
    parser.add_argument(
        "-f", "--force",
        action="store_true",
        help="Force re-parse even if project exists in database",
    )
    return parser.parse_args()


def print_stage(stage_name: str, status: str = "STARTING"):
    """Print a formatted stage header."""
    print("\n" + "=" * 80)
    print(f"[{status}] {stage_name}")
    print("=" * 80)


def main():
    args = parse_args()

    codebase = Path(args.codebase)
    project = args.project
    csv_file = Path(args.csv)

    # Validate paths
    if not codebase.exists():
        print(f"Error: Codebase not found: {codebase}")
        sys.exit(1)

    if not csv_file.exists():
        print(f"Error: CSV file not found: {csv_file}")
        sys.exit(1)

    print("\n" + "#" * 80)
    print("# SECURITY ANALYSIS ORCHESTRATOR")
    print("#" * 80)
    print(f"\nProject: {project}")
    print(f"Codebase: {codebase}")
    print(f"CSV File: {csv_file}")
    print(f"Skip Parser: {args.skip_parser}")
    print(f"Skip Validator: {args.skip_validator}")
    print(f"Force: {args.force}")
    print(f"Started: {datetime.now()}")

    results = {
        "project": project,
        "codebase": str(codebase),
        "csv_file": str(csv_file),
        "started_at": datetime.now().isoformat(),
        "stages": {},
        "token_usage": {
            "parser": {"input_tokens": 0, "output_tokens": 0},
            "tracer": {"input_tokens": 0, "output_tokens": 0},
            "analyzer": {"input_tokens": 0, "output_tokens": 0},
            "validator": {"input_tokens": 0, "output_tokens": 0},
            "total": {"input_tokens": 0, "output_tokens": 0},
        },
    }

    # =========================================================================
    # STAGE 1: PARSER
    # =========================================================================
    if args.skip_parser:
        print_stage("PARSER", "SKIPPED")
        print("Parser skipped by user request")
        results["stages"]["parser"] = {"status": "skipped"}
    else:
        print_stage("PARSER", "STARTING")
        try:
            parser_result = run_parser(
                codebase=codebase,
                project=project,
                force=args.force,
            )
            results["stages"]["parser"] = parser_result
            # Extract token usage
            if "token_usage" in parser_result:
                results["token_usage"]["parser"] = parser_result["token_usage"]
            print_stage("PARSER", "COMPLETED")
        except Exception as e:
            print(f"\n[PARSER ERROR] {type(e).__name__}: {e}")
            results["stages"]["parser"] = {"status": "error", "error": str(e)}
            print_stage("PARSER", "FAILED")
            # Parser failure is not fatal - project might already exist

    # =========================================================================
    # STAGE 2: TRACER
    # =========================================================================
    print_stage("TRACER", "STARTING")
    try:
        tracer_result = run_tracer(
            csv_file=csv_file,
            project=project,
            codebase=codebase,
        )
        results["stages"]["tracer"] = tracer_result
        # Extract token usage
        if "token_usage" in tracer_result:
            results["token_usage"]["tracer"] = tracer_result["token_usage"]

        if tracer_result.get("status") == "failed":
            print_stage("TRACER", "FAILED")
            print(f"Tracer failed: {tracer_result.get('error', 'Unknown error')}")
            results["status"] = "failed"
            results["error"] = "Tracer failed"
            save_results(results)
            return results

        print_stage("TRACER", "COMPLETED")

    except Exception as e:
        print(f"\n[TRACER ERROR] {type(e).__name__}: {e}")
        results["stages"]["tracer"] = {"status": "error", "error": str(e)}
        results["status"] = "failed"
        results["error"] = f"Tracer error: {e}"
        print_stage("TRACER", "FAILED")
        save_results(results)
        return results

    # =========================================================================
    # STAGE 3: ANALYZER
    # =========================================================================
    print_stage("ANALYZER", "STARTING")
    try:
        analyzer_result = run_analyzer(
            tracer_result=tracer_result,
            project=project,
            codebase=codebase,
        )
        results["stages"]["analyzer"] = analyzer_result
        # Extract token usage
        if "token_usage" in analyzer_result:
            results["token_usage"]["analyzer"] = analyzer_result["token_usage"]

        if analyzer_result.get("status") == "failed":
            print_stage("ANALYZER", "FAILED")
            print(f"Analyzer failed: {analyzer_result.get('error', 'Unknown error')}")
            results["status"] = "failed"
            results["error"] = "Analyzer failed"
            save_results(results)
            return results

        print_stage("ANALYZER", "COMPLETED")

    except Exception as e:
        print(f"\n[ANALYZER ERROR] {type(e).__name__}: {e}")
        results["stages"]["analyzer"] = {"status": "error", "error": str(e)}
        results["status"] = "failed"
        results["error"] = f"Analyzer error: {e}"
        print_stage("ANALYZER", "FAILED")
        save_results(results)
        return results

    # =========================================================================
    # STAGE 4: VALIDATOR
    # =========================================================================
    if args.skip_validator:
        print_stage("VALIDATOR", "SKIPPED")
        print("Validator skipped by user request")
        results["stages"]["validator"] = {"status": "skipped"}
    else:
        print_stage("VALIDATOR", "STARTING")
        try:
            validator_result = run_validator(
                analyzer_result=analyzer_result,
                csv_file=csv_file,
            )
            results["stages"]["validator"] = validator_result
            # Extract token usage
            if "token_usage" in validator_result:
                results["token_usage"]["validator"] = validator_result["token_usage"]
            print_stage("VALIDATOR", "COMPLETED")

        except Exception as e:
            print(f"\n[VALIDATOR ERROR] {type(e).__name__}: {e}")
            results["stages"]["validator"] = {"status": "error", "error": str(e)}
            print_stage("VALIDATOR", "FAILED")
            # Validator failure is not fatal - we still have analysis results

    # =========================================================================
    # FINAL SUMMARY
    # =========================================================================
    results["status"] = "completed"
    results["completed_at"] = datetime.now().isoformat()

    # Calculate total token usage
    total_input = 0
    total_output = 0
    for stage in ["parser", "tracer", "analyzer", "validator"]:
        total_input += results["token_usage"][stage].get("input_tokens", 0)
        total_output += results["token_usage"][stage].get("output_tokens", 0)
    results["token_usage"]["total"] = {
        "input_tokens": total_input,
        "output_tokens": total_output,
    }

    print("\n" + "#" * 80)
    print("# ORCHESTRATION COMPLETE")
    print("#" * 80)

    # Print summary
    print("\n## Summary")
    print(f"Project: {project}")
    print(f"Finding: {tracer_result.get('finding', {}).get('vulnerability', 'Unknown')}")
    print(f"Endpoint: {tracer_result.get('request', {}).get('endpoint', 'Unknown')}")

    if "analyzer" in results["stages"]:
        vuln_loc = results["stages"]["analyzer"].get("vulnerability_location", {})
        print(f"\nVulnerability Location:")
        print(f"  File: {vuln_loc.get('file', 'N/A')}")
        print(f"  Line: {vuln_loc.get('line_number', 'N/A')}")
        print(f"  Function: {vuln_loc.get('function_name', 'N/A')}")
        print(f"  Code: {vuln_loc.get('vulnerable_code', 'N/A')}")

    if "validator" in results["stages"] and results["stages"]["validator"].get("status") != "skipped":
        validation = results["stages"]["validator"].get("validation", {})
        print(f"\nValidation Result: {validation.get('result', 'N/A')}")
        print(f"Confidence: {validation.get('confidence', 'N/A')}")

    # Print token usage summary
    print("\n" + "=" * 80)
    print("TOKEN USAGE SUMMARY")
    print("=" * 80)
    print(f"{'Stage':<15} {'Input Tokens':>15} {'Output Tokens':>15} {'Total':>15}")
    print("-" * 60)
    for stage in ["parser", "tracer", "analyzer", "validator"]:
        usage = results["token_usage"][stage]
        inp = usage.get("input_tokens", 0)
        out = usage.get("output_tokens", 0)
        print(f"{stage.capitalize():<15} {inp:>15,} {out:>15,} {inp + out:>15,}")
    print("-" * 60)
    print(f"{'TOTAL':<15} {total_input:>15,} {total_output:>15,} {total_input + total_output:>15,}")
    print("=" * 80)

    save_results(results)
    return results


def save_results(results: dict):
    """Save orchestration results to file."""
    output_file = OUTPUT_DIR / f"orchestrator_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    output_file.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    print(f"\nResults saved to: {output_file}")


if __name__ == "__main__":
    main()
