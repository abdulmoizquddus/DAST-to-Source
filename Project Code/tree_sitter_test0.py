import os
import json
import boto3
from smolagents import CodeAgent, tool
from smolagents.models import Model, ChatMessage
from datetime import datetime
import sys, re

# 1. FORCE THE COLORS
os.environ["FORCE_COLOR"] = "1" 

# 2. Setup Output
output_dir = "output"
os.makedirs(output_dir, exist_ok=True)
log_filename = os.path.join(output_dir, f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")

# 3. The "Format-Preserving" Tee
class OutputLogger:
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.log_file = open(filename, "w", encoding="utf-8")
        self.ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

    def write(self, message):
        self.terminal.write(message)  # Prints to console WITH color
        self.log_file.write(self.ansi_escape.sub('', message))  # Saves to file WITHOUT color codes

    def flush(self):
        self.terminal.flush()
        self.log_file.flush()


logger = OutputLogger(log_filename)
sys.stdout = logger

PROFILE_NAME = "cybersec-sandbox-admin"
MODEL_ID = "eu.anthropic.claude-opus-4-5-20251101-v1:0"
REGION = "eu-west-1"


# BEDROCK MODEL WRAPPER
class BedrockModel(Model):
    def __init__(self):
        super().__init__()
        session = boto3.Session(profile_name=PROFILE_NAME)
        self.client = session.client("bedrock-runtime", region_name=REGION)

    def generate(self, messages, **kwargs):
        system_prompt = None
        bedrock_messages = []

        for m in messages:
            if m.role == "system":
                system_prompt = m.content
                continue
            if m.role not in ("user", "assistant"):
                continue
            bedrock_messages.append({
                "role": m.role,
                "content": m.content
            })

        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": 5000,
            "temperature": 0,
            "messages": bedrock_messages,
        }

        if system_prompt:
            body["system"] = system_prompt

        response = self.client.invoke_model(
            modelId=MODEL_ID,
            body=json.dumps(body),
            contentType="application/json",
            accept="application/json",
        )

        result = json.loads(response["body"].read())
        text = result["content"][0]["text"]

        return ChatMessage(role="assistant", content=text)


# EXISTING TOOLS
@tool
def read_file(path: str) -> str:
    """
    Read a file from the local project directory.

    Args:
        path (str): Absolute or relative path to the file.

    Returns:
        str: File content as text.
    """
    if not os.path.isfile(path):
        return "File not found"
    with open(path, "r", errors="ignore") as f:
        return f.read()


@tool
def list_dir(path: str) -> list:
    """
    List files and folders in a directory.

    Args:
        path (str): Directory path to inspect.

    Returns:
        list: Names of files and subdirectories.
    """
    if not os.path.isdir(path):
        return []
    return os.listdir(path)


# CREATE AGENT
model = BedrockModel()

agent = CodeAgent(
    tools=[read_file, list_dir],
    model=model,
    additional_authorized_imports=[
        "os",
        "pathlib",
        "glob",
        "re",
        "json",
        "posixpath",
        "ntpath",
        "collections",
        "itertools",
    ],
)


# UNIVERSAL LANGUAGE-AGNOSTIC PROMPT
source_code_path = "./DVWA"  # Can be any codebase

task = f"""
You are tasked with performing a comprehensive route/endpoint analysis on the codebase at '{source_code_path}'.
This analysis should work for ANY web application regardless of language, framework, or architecture.

**ANALYSIS 1: Traditional Discovery Approach**

1. **Language & Framework Detection:**
   - Scan the directory structure and files to identify the programming language(s) used
   - Detect the web framework (if any): Express, Flask, Django, Laravel, Spring, Rails, ASP.NET, etc.
   - Identify if it uses file-based routing, code-based routing, or hybrid
   - Look for configuration files (package.json, composer.json, requirements.txt, pom.xml, etc.)

2. **Routing Pattern Discovery:**
   Based on detected language/framework, search for appropriate patterns:
   
   - **PHP**: File paths as URLs, $_GET/$_POST/$_REQUEST parameters, include/require chains, .htaccess rules
   - **JavaScript/Node**: app.get/post/put/delete, router.*, Express/Koa/Fastify patterns, Next.js file-based routes
   - **Python**: @app.route(), @route(), urlpatterns, path(), Flask/Django/FastAPI patterns
   - **Java**: @RequestMapping, @GetMapping, @PostMapping, web.xml, Spring annotations
   - **Ruby**: routes.rb, get/post/put/delete DSL, Rails routing
   - **C#/.NET**: [Route], [HttpGet], MapControllers, ASP.NET routing
   - **Go**: http.HandleFunc, router patterns, Gin/Echo frameworks
   - **Any other language**: Search for HTTP method keywords, route definitions, URL patterns

3. **Endpoint Mapping:**
   - Map discovered routes to their handler files/functions
   - Identify parameters (query, path, body, headers)
   - Find authentication/authorization patterns
   - Document the complete URL → Code mapping

**ANALYSIS 2: Custom AST/CST Parser**

Build a language-agnostic parser that works for the detected language. Your implementation should:

**Step 1: Tokenization Engine**

Write a universal tokenizer that identifies language-specific tokens. The tokenizer should:
```python
# Pseudo-structure (implement actual working code):
class Token:
    type: str        # 'KEYWORD', 'IDENTIFIER', 'OPERATOR', 'STRING', 'NUMBER', etc.
    value: str       # Actual text
    line: int        # Line number
    column: int      # Column position
    
def tokenize(source_code, language):
    # Implement language-specific tokenization rules
    # Common patterns across languages:
    # - String literals (single/double quotes)
    # - Comments (// /* */ # etc.)
    # - Keywords (if, for, function, class, etc.)
    # - Identifiers (variable names, function names)
    # - Operators (+, -, *, =, ==, etc.)
    # - Delimiters (parentheses, brackets, braces)
    # - Language-specific tokens (decorators @, superglobals $_, etc.)
    pass
```

**Step 2: Syntax Tree Construction**

Build a parser that creates a hierarchical tree structure:
```python
class ASTNode:
    type: str              # Node type: 'function_call', 'variable_access', 'route_definition', etc.
    value: Any             # Node value/data
    children: List[ASTNode]  # Child nodes
    metadata: dict         # Line number, file path, additional context
    
def parse(tokens, language):
    # Build syntax tree based on language grammar rules
    # Key structures to identify:
    # - Function/method definitions
    # - Function/method calls
    # - Variable assignments and accesses
    # - Control flow (if, switch, loops)
    # - Import/include statements
    # - Decorators/annotations
    # - Class definitions
    pass
```

**Step 3: Pattern Recognition**

Walk the syntax tree to find routing patterns specific to the detected framework:
```python
def extract_routes(ast, language, framework):
    routes = []
    
    # Define language/framework-specific patterns to search for:
    patterns = {{
        'php': ['$_GET', '$_POST', '$_REQUEST', 'include', 'require'],
        'javascript': ['app.get', 'app.post', 'router.', '.route('],
        'python': ['@route', '@app.route', 'path(', 'url('],
        'java': ['@RequestMapping', '@GetMapping', '@PostMapping'],
        'ruby': ['get ', 'post ', 'put ', 'delete '],
        'csharp': ['[Route', '[HttpGet', '[HttpPost'],
        'go': ['HandleFunc', 'Handle']
    }}
    
    # Walk tree and extract matching patterns
    # For each match, extract:
    # - HTTP method (GET, POST, etc.)
    # - Route path/pattern
    # - Handler function/file
    # - Parameters (query, path, body)
    # - Line number and context
    
    return routes
```

**Step 4: Implementation Requirements**

Your parser MUST:
- Use ONLY standard library (re, string, collections, itertools, etc.)
- Handle multiple languages (detect and adapt)
- Support nested structures (functions within classes, nested blocks)
- Skip comments and whitespace appropriately
- Handle edge cases (escape sequences in strings, multi-line statements)
- Provide detailed error messages for unparseable code
- Be efficient (don't load entire large files into memory at once)

**Step 5: Output Structure**

For each file analyzed, output:
```json
{{
  "file": "path/to/file.ext",
  "language": "detected_language",
  "tokens_count": 1250,
  "parse_time_ms": 45,
  "syntax_tree_depth": 8,
  "routes_found": [
    {{
      "type": "http_endpoint",
      "method": "GET|POST|PUT|DELETE|PATCH|ANY",
      "path": "/api/users/:id",
      "handler": "getUserById",
      "handler_location": "controllers/users.js:line 42",
      "parameters": [
        {{"name": "id", "type": "path", "line": 42}},
        {{"name": "filter", "type": "query", "line": 45}}
      ],
      "authentication_required": true,
      "line": 42
    }}
  ],
  "includes_dependencies": [
    {{"type": "include", "file": "config.php", "line": 3}}
  ]
}}
```

**ANALYSIS 3: Comprehensive Comparison**

Compare both approaches across multiple dimensions:

1. **Coverage Comparison:**
   - Total endpoints found by each method
   - Unique endpoints found only by traditional approach
   - Unique endpoints found only by custom parser
   - Which approach had better recall?

2. **Accuracy Assessment:**
   - False positives (non-routes detected as routes)
   - False negatives (missed routes)
   - Correctness of extracted metadata (line numbers, parameters)

3. **Detail & Context:**
   - Which provided more context? (line numbers, parameters, authentication)
   - Which better mapped the application structure?
   - Which identified dependencies/includes?

4. **Performance:**
   - Execution time for each approach
   - Memory usage (if measurable)
   - Scalability to large codebases

5. **Maintainability:**
   - Which approach is easier to extend to new frameworks?
   - Which is more robust to code variations?
   - Which provides better error messages?

**FINAL OUTPUT FORMAT:**
```json
{{
  "codebase_info": {{
    "path": "{source_code_path}",
    "detected_languages": ["php", "javascript"],
    "primary_language": "php",
    "framework": "custom/none",
    "routing_type": "file-based",
    "total_files_analyzed": 50,
    "total_code_lines": 15000
  }},
  
  "analysis_1_traditional": {{
    "method": "pattern matching and heuristics",
    "approach_description": "...",
    "execution_time_seconds": 2.5,
    "files_scanned": 50,
    "endpoints_discovered": [
      {{
        "url": "/vulnerabilities/sqli/",
        "file": "vulnerabilities/sqli/index.php",
        "method": "ANY",
        "parameters": ["id"]
      }}
    ],
    "total_endpoints": 15,
    "total_parameters": 35,
    "confidence": "high|medium|low"
  }},
  
  "analysis_2_custom_parser": {{
    "method": "AST/CST parsing",
    "parser_implementation": {{
      "tokenizer_rules": "description of tokenization approach",
      "grammar_rules": "description of parsing rules",
      "pattern_matchers": "list of route pattern matchers implemented"
    }},
    "execution_time_seconds": 4.2,
    "files_parsed_successfully": 48,
    "files_failed": 2,
    "total_tokens_generated": 125000,
    "syntax_trees_example": [
      {{
        "file": "example.php",
        "tree": {{"type": "program", "children": [...]}}
      }}
    ],
    "endpoints_discovered": [
      {{
        "url": "/vulnerabilities/sqli/",
        "file": "vulnerabilities/sqli/index.php",
        "method": "GET",
        "line": 15,
        "parameters": [
          {{"name": "id", "type": "GET", "line": 15}}
        ],
        "includes": ["../../dvwa/includes/dvwaPage.inc.php"]
      }}
    ],
    "total_endpoints": 22,
    "total_parameters": 48,
    "confidence": "high|medium|low"
  }},
  
  "analysis_3_comparison": {{
    "coverage": {{
      "traditional_unique_endpoints": 2,
      "parser_unique_endpoints": 9,
      "common_endpoints": 13,
      "winner": "custom_parser",
      "reason": "Found 40% more endpoints with precise line numbers"
    }},
    "accuracy": {{
      "traditional_false_positives": 1,
      "parser_false_positives": 0,
      "traditional_accuracy": "87%",
      "parser_accuracy": "95%",
      "winner": "custom_parser"
    }},
    "detail_level": {{
      "traditional_metadata": ["file_path", "url"],
      "parser_metadata": ["file_path", "url", "line_number", "http_method", "parameters", "includes"],
      "winner": "custom_parser",
      "reason": "Provides line-level precision and full context"
    }},
    "performance": {{
      "traditional_time": 2.5,
      "parser_time": 4.2,
      "winner": "traditional",
      "reason": "1.7x faster but less accurate"
    }},
    "recommendations": {{
      "best_for_quick_scan": "traditional approach",
      "best_for_security_audit": "custom parser",
      "best_for_documentation": "custom parser",
      "overall_recommendation": "Use custom parser for thorough analysis, traditional for rapid reconnaissance"
    }}
  }},
  
  "insights": {{
    "application_structure": "description of how the app is organized",
    "routing_patterns": "description of routing approach used",
    "security_observations": "any security-relevant patterns noticed",
    "complexity_assessment": "simple|moderate|complex routing logic"
  }}
}}
```

**CRITICAL REQUIREMENTS:**

1. **Adaptability**: Code must detect the language and adapt accordingly
2. **No External Libraries**: Only use Python standard library for the parser
3. **Production Quality**: Code should be well-commented, modular, and reusable
4. **Error Handling**: Gracefully handle malformed code and report issues
5. **Extensibility**: Structure should make it easy to add new languages/frameworks
6. **Completeness**: Analyze ALL discoverable routes, don't stop at a sample
7. **Verification**: Cross-check findings between both methods

Begin the analysis now. Work systematically through each phase and provide comprehensive results.
"""

try:
    print(f"--- Universal Codebase Analysis Started: {datetime.now()} ---")
    result = agent.run(task)
    
    # Save the final result to a JSON file
    result_filename = os.path.join(output_dir, f"universal_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    with open(result_filename, 'w') as f:
        json.dump(result, f, indent=2)
    
    print(f"\n--- Result saved to: {result_filename} ---")
    
finally:
    # Always close the file and reset the terminal
    sys.stdout = sys.__stdout__
    logger.log_file.close()