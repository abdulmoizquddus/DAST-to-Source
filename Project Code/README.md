# Multi-Agent Security Vulnerability Analysis Pipeline

A multi-agent system that automatically traces DAST (Dynamic Application Security Testing) findings to their source code, analyzes vulnerable code patterns, and validates vulnerabilities against live applications using LLM-powered agents.

## Overview

This pipeline bridges the gap between DAST scan results and source code by:
1. **Parsing** source code into an Abstract Syntax Tree (AST) stored in PostgreSQL
2. **Tracing** DAST findings (endpoints) to their handler functions in source code
3. **Analyzing** handler code to identify the exact vulnerable lines
4. **Validating** vulnerabilities by sending crafted payloads to a live application

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        Security Analysis Pipeline                            │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│   ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐             │
│   │  Parser  │───▶│  Tracer  │───▶│ Analyzer │───▶│Validator │             │
│   └──────────┘    └──────────┘    └──────────┘    └──────────┘             │
│        │               │               │               │                    │
│        ▼               ▼               ▼               ▼                    │
│   ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐             │
│   │   AST    │    │ Handler  │    │  Vuln    │    │ TP / FP  │             │
│   │ Database │    │  Files   │    │ Location │    │  Result  │             │
│   └──────────┘    └──────────┘    └──────────┘    └──────────┘             │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Features

- **Multi-language AST parsing**: JavaScript, TypeScript, Python, PHP, Java, Go, Ruby, and more
- **Framework-aware routing**: Supports Express, Flask, Django, FastAPI, Spring, Laravel, Rails, ASP.NET
- **LLM-powered analysis**: Uses Claude via AWS Bedrock for intelligent code analysis
- **Automated validation**: Sends real payloads to verify exploitability
- **Structured output**: JSON results with vulnerability location, evidence, and confidence scores

## Prerequisites

- Python 3.10+
- PostgreSQL 14+
- AWS Account with Bedrock access (Claude model enabled)
- Node.js (for tree-sitter parsers)

## Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/security-analysis-pipeline.git
   cd security-analysis-pipeline
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # Linux/Mac
   # or
   .\venv\Scripts\activate   # Windows
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment**
   ```bash
   cp .env.example .env
   # Edit .env with your credentials
   ```

5. **Setup PostgreSQL database**
   ```bash
   # Create database (or let the pipeline create it)
   createdb ast_database
   ```

## Configuration

Edit `.env` file with your settings:

```env
# AWS Bedrock Configuration
AWS_PROFILE=your-aws-profile-name
AWS_REGION=us-east-1
BEDROCK_MODEL_ID=eu.anthropic.claude-opus-4-5-20251101-v1:0

# PostgreSQL Database Configuration
DB_HOST=localhost
DB_PORT=5432
DB_USER=postgres
DB_PASSWORD=your-secure-password
DB_NAME=ast_database

# Target Application (for validator)
TARGET_HOST=127.0.0.1:3000
```

### AWS Bedrock Setup

1. Enable Claude model access in AWS Bedrock console
2. Configure AWS CLI with appropriate credentials:
   ```bash
   aws configure --profile your-aws-profile-name
   ```

## Usage

### Full Pipeline

Run the complete analysis pipeline:

```bash
python agents/main.py \
  --codebase ./path/to/source/code \
  --project my-project \
  --csv findings.csv
```

### Options

| Flag | Description |
|------|-------------|
| `-b, --codebase` | Path to source code directory |
| `-p, --project` | Project name for database |
| `-c, --csv` | Path to DAST findings CSV |
| `--skip-parser` | Skip parsing (if already done) |
| `--skip-validator` | Skip validation (if no live app) |
| `-f, --force` | Force re-parse existing project |

### Individual Agents

Run agents separately:

```bash
# Parser only
python agents/agent_parser_langchain.py -b ./codebase -p myproject

# Tracer only
python agents/agent_tracer_langchain.py -c findings.csv -p myproject -b ./codebase

# Analyzer only (requires tracer result)
python agents/agent_vuln_analyzer_langchain.py -t tracer_result.json -p myproject -b ./codebase

# Validator only (requires analyzer result)
python agents/agent_validator_langchain.py -a analyzer_result.json -c findings.csv
```

## DAST Findings CSV Format

The input CSV should have these columns:

| Column | Description |
|--------|-------------|
| `Observations` | Vulnerability type (e.g., "SQL Injection") |
| `Severity` | Risk level (High, Medium, Low) |
| `Summary` | Brief description |
| `Implication` | Security impact |
| `Recommendation` | Fix suggestion |
| `Comment` | Raw HTTP request |

Example:
```csv
Observations,Severity,Summary,Implication,Recommendation,Comment
SQL Injection,High,SQL injection in login,Data breach,Use parameterized queries,"POST /api/login HTTP/1.1
Host: 127.0.0.1:3000
Content-Type: application/json

{""email"":""admin@test.com"",""password"":""test""}"
```

## Pipeline Stages

### 1. Parser Agent

Parses source code into an AST and stores it in PostgreSQL:
- Detects programming languages automatically
- Identifies routing patterns (declarative, imperative, convention-based)
- Extracts function definitions, classes, and routes

### 2. Tracer Agent

Maps DAST findings to source code handlers:
- Extracts endpoint and HTTP method from findings
- Searches routing files for matching routes
- Locates handler functions via AST database or import analysis

### 3. Analyzer Agent

Identifies vulnerable code within handlers:
- Reads handler source files
- Searches for dangerous patterns (user input → sink)
- Reports exact line number, function, and vulnerability explanation

### 4. Validator Agent

Confirms exploitability against live application:
- Parses original HTTP request from DAST report
- Injects validation payloads (XSS, SQLi, etc.)
- Sends requests and analyzes responses
- Returns TRUE_POSITIVE, FALSE_POSITIVE, or INCONCLUSIVE

## Output

Results are saved to `filebase/` directory:

```json
{
  "project": "juice-shop",
  "status": "completed",
  "stages": {
    "tracer": {
      "finding": {"vulnerability": "SQL Injection", "severity": "High"},
      "handler_files": ["routes/login.ts"]
    },
    "analyzer": {
      "vulnerability_location": {
        "file": "routes/login.ts",
        "line_number": 29,
        "function_name": "login",
        "vulnerable_code": "models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`)",
        "why_vulnerable": "User input directly interpolated into SQL query"
      }
    },
    "validator": {
      "validation": {
        "result": "TRUE_POSITIVE",
        "confidence": "HIGH",
        "evidence": "SQL error message returned in response"
      }
    }
  },
  "token_usage": {
    "total": {"input_tokens": 481948, "output_tokens": 12303}
  }
}
```

## Project Structure

```
├── agents/
│   ├── main.py                      # Pipeline orchestrator
│   ├── config.py                    # Centralized configuration
│   ├── agent_parser_langchain.py    # AST parser agent
│   ├── agent_tracer_langchain.py    # Code tracer agent
│   ├── agent_vuln_analyzer_langchain.py  # Vulnerability analyzer
│   └── agent_validator_langchain.py # Exploitation validator
├── tools/
│   ├── ast_tools.py                 # AST database queries
│   ├── dast_tools.py                # DAST CSV parsing
│   ├── file_tools.py                # File operations
│   ├── route_tools.py               # Route matching
│   └── validator_tools.py           # HTTP validation
├── database/
│   ├── setup_postgres.py            # Database schema
│   ├── import_any_project.py        # AST importer
│   └── query_ast_database.py        # Database queries
├── skills/
│   ├── tracer-workflow/             # Tracer instructions
│   └── vulnerability-analyzer/      # Analyzer instructions
├── .env.example                     # Configuration template
├── requirements.txt                 # Python dependencies
└── README.md                        # This file
```

## Supported Vulnerability Types

| Type | Validation Method |
|------|-------------------|
| SQL Injection | Error-based, authentication bypass detection |
| Cross-Site Scripting (XSS) | Payload reflection, marker detection |
| Stored XSS | Store and retrieve payload verification |
| Command Injection | Command output marker detection |
| Path Traversal | Sensitive file content detection |
| CSRF | Token absence verification |
| Broken Access Control | Authorization bypass testing |
| File Upload | Dangerous extension acceptance |

## Limitations

- Requires AWS Bedrock access with Claude models
- Validator needs a running instance of the target application
- Large codebases may require significant parsing time
- Token usage can be substantial (~500k tokens per vulnerability)

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Submit a pull request

## License

[Add your license here]

## Acknowledgments

- Built with [LangChain](https://langchain.com/) and [AWS Bedrock](https://aws.amazon.com/bedrock/)
- Tested against [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
