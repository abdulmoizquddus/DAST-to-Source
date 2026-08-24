"""
Route matching tools for finding route definitions and extracting handlers.
Supports multiple frameworks: Express, Flask, Django, FastAPI, Spring, Laravel, Rails, ASP.NET
"""
import re
from smolagents import tool


# =============================================================================
# FRAMEWORK-SPECIFIC PATTERNS
# =============================================================================

FRAMEWORK_PATTERNS = {
    # Express.js / Node.js
    "express": {
        "route_patterns": [
            r"\.(get|post|put|delete|patch|use|all)\s*\(\s*['\"]([^'\"]+)['\"]",
            r"router\.(get|post|put|delete|patch|use|all)\s*\(\s*['\"]([^'\"]+)['\"]",
        ],
        "handler_patterns": [
            r",\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\)\s*\)?\s*;?\s*$",  # handler() with optional trailing ; and whitespace
            r",\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*;?\s*$",  # handler with optional trailing ; and whitespace
            r",\s*([a-zA-Z_][a-zA-Z0-9_.]*)\s*\)?\s*;?\s*$",  # module.handler
            r",\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\)",  # handler() anywhere in line (fallback)
        ],
        "import_patterns": [
            r"import\s+\*\s+as\s+(\w+)\s+from\s*['\"]([^'\"]+)['\"]",  # import * as x from 'path' (namespace import)
            r"import\s*\{[^}]*\b(\w+)\b[^}]*\}\s*from\s*['\"]([^'\"]+)['\"]",  # import { x } from 'path'
            r"import\s+(\w+)\s+from\s*['\"]([^'\"]+)['\"]",  # import x from 'path'
            r"const\s*\{[^}]*\b(\w+)\b[^}]*\}\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",  # const { x } = require('path')
            r"const\s+(\w+)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)",  # const x = require('path')
        ],
    },

    # Flask (Python)
    "flask": {
        "route_patterns": [
            r"@\w+\.route\s*\(\s*['\"]([^'\"]+)['\"]",  # @app.route('/path')
            r"@\w+\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]",  # @app.get('/path')
            r"\.add_url_rule\s*\(\s*['\"]([^'\"]+)['\"]",  # app.add_url_rule('/path', ...)
        ],
        "handler_patterns": [
            r"def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",  # def handler():
            r"view_func\s*=\s*([a-zA-Z_][a-zA-Z0-9_]*)",  # view_func=handler
            r"endpoint\s*=\s*['\"]([^'\"]+)['\"]",  # endpoint='handler'
        ],
        "import_patterns": [
            r"from\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s+import\s+.*\b(\w+)\b",  # from module import handler
            r"import\s+([a-zA-Z_][a-zA-Z0-9_.]*)",  # import module
        ],
    },

    # Django (Python)
    "django": {
        "route_patterns": [
            r"path\s*\(\s*['\"]([^'\"]*)['\"]",  # path('url/', ...)
            r"re_path\s*\(\s*r?['\"]([^'\"]+)['\"]",  # re_path(r'^url/$', ...)
            r"url\s*\(\s*r?['\"]([^'\"]+)['\"]",  # url(r'^url/$', ...)
        ],
        "handler_patterns": [
            r",\s*([a-zA-Z_][a-zA-Z0-9_]*\.as_view)\s*\(",  # ViewClass.as_view()
            r",\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,",  # function_view,
            r",\s*([a-zA-Z_][a-zA-Z0-9_.]+)\s*\)",  # views.handler)
            r"name\s*=\s*['\"]([^'\"]+)['\"]",  # name='view_name'
        ],
        "import_patterns": [
            r"from\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s+import\s+.*\b(\w+)\b",
            r"from\s+\.(\w+)\s+import",  # from .views import
        ],
    },

    # FastAPI (Python)
    "fastapi": {
        "route_patterns": [
            r"@\w+\.(get|post|put|delete|patch|options|head)\s*\(\s*['\"]([^'\"]+)['\"]",  # @app.get('/path')
            r"\.add_api_route\s*\(\s*['\"]([^'\"]+)['\"]",  # app.add_api_route('/path', ...)
        ],
        "handler_patterns": [
            r"def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",  # def handler():
            r"async\s+def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",  # async def handler():
        ],
        "import_patterns": [
            r"from\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s+import\s+.*\b(\w+)\b",
        ],
    },

    # Spring Boot (Java)
    "spring": {
        "route_patterns": [
            r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]",
            r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*['\"]([^'\"]+)['\"]",
            r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*\{[^}]*['\"]([^'\"]+)['\"]",
        ],
        "handler_patterns": [
            r"public\s+\w+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",  # public ReturnType methodName(
            r"private\s+\w+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",
        ],
        "import_patterns": [
            r"import\s+([a-zA-Z_][a-zA-Z0-9_.]+)\.([a-zA-Z_][a-zA-Z0-9_]*)\s*;",  # import package.Class;
        ],
    },

    # Laravel (PHP)
    "laravel": {
        "route_patterns": [
            r"Route::(get|post|put|delete|patch|any|match)\s*\(\s*['\"]([^'\"]+)['\"]",
            r"->(?:get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]",
        ],
        "handler_patterns": [
            r"\[\s*([a-zA-Z_][a-zA-Z0-9_\\]*::class)\s*,\s*['\"]([a-zA-Z_][a-zA-Z0-9_]*)['\"]",  # [Controller::class, 'method']
            r"['\"]([a-zA-Z_][a-zA-Z0-9_\\]*@[a-zA-Z_][a-zA-Z0-9_]*)['\"]",  # 'Controller@method'
            r"->uses\s*\(\s*['\"]([^'\"]+)['\"]",  # ->uses('Controller@method')
        ],
        "import_patterns": [
            r"use\s+([a-zA-Z_][a-zA-Z0-9_\\]+)\s*;",  # use App\Http\Controllers\Controller;
        ],
    },

    # Ruby on Rails
    "rails": {
        "route_patterns": [
            r"(get|post|put|patch|delete)\s+['\"]([^'\"]+)['\"]",
            r"match\s+['\"]([^'\"]+)['\"]",
            r"resources?\s+:([a-zA-Z_][a-zA-Z0-9_]*)",
        ],
        "handler_patterns": [
            r"to:\s*['\"]([^'\"#]+)#([^'\"]+)['\"]",  # to: 'controller#action'
            r"controller:\s*['\"]?:?([a-zA-Z_][a-zA-Z0-9_]*)",  # controller: :users
            r"action:\s*['\"]?:?([a-zA-Z_][a-zA-Z0-9_]*)",  # action: :show
        ],
        "import_patterns": [
            r"require\s+['\"]([^'\"]+)['\"]",
            r"require_relative\s+['\"]([^'\"]+)['\"]",
        ],
    },

    # ASP.NET Core (C#)
    "aspnet": {
        "route_patterns": [
            r'\[(?:Http)?(Get|Post|Put|Delete|Patch|Route)\s*\(\s*"([^"]+)"\s*\)\]',
            r'\[Route\s*\(\s*"([^"]+)"\s*\)\]',
        ],
        "handler_patterns": [
            r"public\s+(?:async\s+)?(?:Task<)?(?:IActionResult|ActionResult|\w+>?)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",
        ],
        "import_patterns": [
            r"using\s+([a-zA-Z_][a-zA-Z0-9_.]+)\s*;",
        ],
    },

    # Generic fallback - tries common patterns
    "generic": {
        "route_patterns": [
            r"['\"/]([a-zA-Z0-9_/-]+)['\"]",  # Any quoted path-like string
        ],
        "handler_patterns": [
            r"(?:def|function|func|public|private)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(",
        ],
        "import_patterns": [
            r"(?:import|require|use|from)\s+['\"]?([^'\";\s]+)",
        ],
    },
}

# Map routing_style values to framework keys
ROUTING_STYLE_MAP = {
    "express": "express",
    "express.js": "express",
    "node": "express",
    "nodejs": "express",
    "declarative": "express",  # Common metadata value for Express apps
    "flask": "flask",
    "django": "django",
    "fastapi": "fastapi",
    "fast-api": "fastapi",
    "spring": "spring",
    "springboot": "spring",
    "spring-boot": "spring",
    "spring boot": "spring",
    "laravel": "laravel",
    "php": "laravel",
    "rails": "rails",
    "ruby": "rails",
    "ruby on rails": "rails",
    "rubyonrails": "rails",
    "aspnet": "aspnet",
    "asp.net": "aspnet",
    "dotnet": "aspnet",
    ".net": "aspnet",
    "csharp": "aspnet",
    "c#": "aspnet",
}


def _get_framework_patterns(routing_style: str = None) -> dict:
    """Get the appropriate patterns for a routing style."""
    if routing_style:
        style_lower = routing_style.lower().strip()
        framework = ROUTING_STYLE_MAP.get(style_lower, style_lower)
        if framework in FRAMEWORK_PATTERNS:
            return FRAMEWORK_PATTERNS[framework]
    return FRAMEWORK_PATTERNS["generic"]


def _match_route_pattern(endpoint: str, route_pattern: str) -> bool:
    """Check if endpoint matches a route pattern (handles :param, {param}, and * wildcards)."""
    endpoint_parts = [p for p in endpoint.split('/') if p]
    pattern_parts = [p for p in route_pattern.split('/') if p]

    if len(endpoint_parts) != len(pattern_parts):
        return False

    for ep, pp in zip(endpoint_parts, pattern_parts):
        # Handle various parameter syntaxes
        if (pp.startswith(':') or pp.startswith('{') or pp.startswith('<') or
            pp == '*' or re.match(r'^\(\?P?<\w+>', pp)):
            continue  # Parameterized segment matches anything
        if ep.lower() != pp.lower():
            return False
    return True


def _extract_route_path(line: str, patterns: list) -> str:
    """Extract route path from a line using framework-specific patterns."""
    for pattern in patterns:
        match = re.search(pattern, line, re.IGNORECASE)
        if match:
            # Return the last group (usually the path)
            groups = match.groups()
            for g in reversed(groups):
                if g and '/' in g:
                    return g
            return groups[-1] if groups else None
    return None


def _extract_handler_name(line: str, patterns: list) -> str:
    """Extract handler function name using framework-specific patterns.
    Returns the full handler reference (including module prefix if present).
    """
    # For Express-style routes with multiple handlers, extract the last one
    # Pattern to find all function calls like handler() or module.handler() or handler(args)
    # Also match handlers without parentheses (middleware references)
    all_handlers_pattern = r'([a-zA-Z_][a-zA-Z0-9_.]*)\s*\([^)]*\)'  # handler() or handler(args)
    all_matches = re.findall(all_handlers_pattern, line)

    # Also find bare handler references (no parentheses) - common for middleware
    bare_handlers_pattern = r',\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:,|$|\))'  # , handler, or , handler)
    bare_matches = re.findall(bare_handlers_pattern, line)
    all_matches.extend(bare_matches)

    # Filter out route method calls (app.get, router.post, etc.) - these are not handlers
    route_methods = ['app.get', 'app.post', 'app.put', 'app.delete', 'app.patch', 'app.use', 'app.all', 'app.route',
                     'router.get', 'router.post', 'router.put', 'router.delete', 'router.patch', 'router.use', 'router.all']
    all_matches = [m for m in all_matches if m not in route_methods]

    # Filter out common Express middleware prefixes and keep the last actual handler
    middleware_prefixes = ['security.', 'verify.', 'auth.', 'middleware.', 'rateLimit']
    if all_matches:
        # Prefer the last non-middleware handler
        for handler in reversed(all_matches):
            if not any(handler.startswith(prefix) or handler == prefix.rstrip('.') for prefix in middleware_prefixes):
                # Return full handler (with module prefix) for import resolution
                return handler
        # If all are middleware, return the last one anyway
        return all_matches[-1]

    # Fallback to original pattern matching
    for pattern in patterns:
        match = re.search(pattern, line, re.IGNORECASE)
        if match:
            groups = match.groups()
            # Return first non-None group
            for g in groups:
                if g:
                    return g
    return None


@tool
def find_route_in_file(file_content: str, endpoint: str, method: str, routing_style: str = None) -> dict:
    """
    Find route definition for an endpoint in a routing file.
    Supports multiple frameworks: Express, Flask, Django, FastAPI, Spring, Laravel, Rails, ASP.NET.

    Args:
        file_content (str): Content of the routing file.
        endpoint (str): The endpoint path to find (e.g., '/rest/products/6/reviews').
        method (str): HTTP method (e.g., 'GET', 'POST', 'PUT').
        routing_style (str): Optional framework hint (e.g., 'express', 'flask', 'django').

    Returns:
        dict: Contains matched routes with line numbers, match type, and extracted handler.
    """
    lines = file_content.split('\n')
    matches = []

    # Get framework-specific patterns
    fw_patterns = _get_framework_patterns(routing_style)
    route_patterns = fw_patterns["route_patterns"]
    handler_patterns = fw_patterns["handler_patterns"]

    # Tokenize endpoint for fallback search
    endpoint_tokens = [t for t in endpoint.split('/') if t and not t.isdigit()]

    # Normalize endpoint (remove trailing slash for matching)
    endpoint_normalized = endpoint.rstrip('/')

    # First try: exact endpoint match in any line (must be complete path as first argument)
    for line_num, line in enumerate(lines, 1):
        # Check for exact match - path must be the first argument to a route method
        # Valid: app.use('/path', ...) or router.get('/path', ...)
        # Invalid: app.use(robots({ Disallow: '/path' })) - path is inside nested object
        exact_patterns = [
            # Path as first argument after route method: .use('/path' or .get('/path' etc.
            rf"\.(get|post|put|delete|patch|use|all|route)\s*\(\s*'{re.escape(endpoint_normalized)}'",
            rf'\.(get|post|put|delete|patch|use|all|route)\s*\(\s*"{re.escape(endpoint_normalized)}"',
            rf"\.(get|post|put|delete|patch|use|all|route)\s*\(\s*'{re.escape(endpoint_normalized)}/'",
            rf'\.(get|post|put|delete|patch|use|all|route)\s*\(\s*"{re.escape(endpoint_normalized)}/"',
        ]
        if any(re.search(p, line) for p in exact_patterns):
            handler = _extract_handler_name(line, handler_patterns)
            # If no handler on this line, check next few lines (for decorators)
            if not handler:
                for i in range(1, 4):
                    if line_num + i - 1 < len(lines):
                        handler = _extract_handler_name(lines[line_num + i - 1], handler_patterns)
                        if handler:
                            break
            matches.append({
                'line_number': line_num,
                'content': line.strip(),
                'match_type': 'exact',
                'handler_name': handler
            })

    # Second try: parameterized route matching
    if not matches:
        method_lower = method.lower()
        for line_num, line in enumerate(lines, 1):
            route_path = _extract_route_path(line, route_patterns)
            if route_path and _match_route_pattern(endpoint, route_path):
                # Check HTTP method matches (if visible in the line)
                line_lower = line.lower()
                method_match = (method_lower in line_lower or
                               'route' in line_lower or
                               'path' in line_lower or
                               'use' in line_lower or
                               'all' in line_lower)

                if method_match:
                    handler = _extract_handler_name(line, handler_patterns)
                    if not handler:
                        for i in range(1, 4):
                            if line_num + i - 1 < len(lines):
                                handler = _extract_handler_name(lines[line_num + i - 1], handler_patterns)
                                if handler:
                                    break
                    matches.append({
                        'line_number': line_num,
                        'content': line.strip(),
                        'match_type': 'pattern',
                        'route_path': route_path,
                        'handler_name': handler
                    })

    # Third try: token-based search (last resort)
    if not matches and endpoint_tokens:
        last_token = endpoint_tokens[-1]
        method_lower = method.lower()
        # Keywords that indicate import/require lines (not route definitions)
        import_keywords = ['import ', 'require(', 'from ', 'use ', 'include ']
        # Count segments in endpoint for path validation
        endpoint_segment_count = len([p for p in endpoint.split('/') if p])

        for line_num, line in enumerate(lines, 1):
            if last_token.lower() in line.lower():
                # Skip import/require statements - they're not route definitions
                line_lower = line.lower().strip()
                if any(line_lower.startswith(kw) or kw in line_lower[:30] for kw in import_keywords):
                    continue

                route_path = _extract_route_path(line, route_patterns)
                if route_path:
                    # Validate HTTP method matches
                    method_match = (method_lower in line_lower or
                                   '.use(' in line_lower or
                                   '.all(' in line_lower or
                                   '.route(' in line_lower)
                    if not method_match:
                        continue

                    # Validate path segment count matches (allow +/- 0 difference for exact, parameterized paths may differ)
                    route_segment_count = len([p for p in route_path.split('/') if p])
                    if abs(route_segment_count - endpoint_segment_count) > 0:
                        continue  # Path structures don't match

                    handler = _extract_handler_name(line, handler_patterns)
                    if not handler:
                        for i in range(1, 4):
                            if line_num + i - 1 < len(lines):
                                handler = _extract_handler_name(lines[line_num + i - 1], handler_patterns)
                                if handler:
                                    break
                    matches.append({
                        'line_number': line_num,
                        'content': line.strip(),
                        'match_type': 'token',
                        'route_path': route_path,
                        'handler_name': handler
                    })

    # Fourth try: middleware-only fallback (for routes using only .use() without specific HTTP methods)
    # This catches routes like: app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
    if not matches:
        # Keywords that indicate import/require lines (not route definitions)
        import_keywords = ['import ', 'require(', 'from ', 'include ']

        for line_num, line in enumerate(lines, 1):
            line_lower = line.lower().strip()

            # Skip import statements
            if any(line_lower.startswith(kw) or kw in line_lower[:30] for kw in import_keywords):
                continue

            # Only look for .use() routes in this fallback
            if '.use(' not in line_lower:
                continue

            route_path = _extract_route_path(line, route_patterns)
            if route_path:
                # Check if the endpoint matches the route path (exact or pattern match)
                path_matches = False

                # Exact path match (normalized)
                route_normalized = route_path.rstrip('/')
                if endpoint_normalized == route_normalized:
                    path_matches = True
                # Pattern match (for parameterized routes)
                elif _match_route_pattern(endpoint, route_path):
                    path_matches = True
                # Check if endpoint starts with route path (for prefix middleware)
                elif endpoint_normalized.startswith(route_normalized):
                    path_matches = True

                if path_matches:
                    handler = _extract_handler_name(line, handler_patterns)
                    if not handler:
                        for i in range(1, 4):
                            if line_num + i - 1 < len(lines):
                                handler = _extract_handler_name(lines[line_num + i - 1], handler_patterns)
                                if handler:
                                    break
                    matches.append({
                        'line_number': line_num,
                        'content': line.strip(),
                        'match_type': 'middleware',
                        'route_path': route_path,
                        'handler_name': handler
                    })

    return {
        'endpoint': endpoint,
        'method': method,
        'routing_style': routing_style or 'auto-detect',
        'tokens': endpoint_tokens,
        'total_matches': len(matches),
        'matches': matches[:10],  # Limit results
    }


@tool
def extract_handler_file_from_imports(file_content: str, handler_name: str, routing_style: str = None) -> dict:
    """
    Find where a handler function is imported from in a file.
    Supports multiple languages: JavaScript/TypeScript, Python, Java, PHP, Ruby, C#.

    Args:
        file_content (str): Content of the file containing imports.
        handler_name (str): Name of the handler function to find.
        routing_style (str): Optional framework hint to use appropriate import patterns.

    Returns:
        dict: Contains the import statement and extracted file path.
    """
    # Handle dict input (from read_code_file) - extract content string
    if isinstance(file_content, dict):
        file_content = file_content.get('content', '')
    if not file_content:
        return {'found': False, 'handler_name': handler_name, 'message': 'No file content provided'}

    lines = file_content.split('\n')

    # Get framework-specific patterns
    fw_patterns = _get_framework_patterns(routing_style)
    import_patterns = fw_patterns["import_patterns"]

    # Also try generic patterns
    generic_patterns = FRAMEWORK_PATTERNS["generic"]["import_patterns"]
    all_patterns = import_patterns + [p for p in generic_patterns if p not in import_patterns]

    # Handle module-prefixed handlers (e.g., 'basketItems.addBasketItem')
    # Extract both the full handler and module prefix to search for
    search_terms = [handler_name]
    module_prefix = None
    if '.' in handler_name:
        module_prefix = handler_name.split('.')[0]
        search_terms.append(module_prefix)

    for search_term in search_terms:
        for line_num, line in enumerate(lines, 1):
            if search_term in line:
                # Check if it's an import/require/use line
                line_lower = line.lower()
                is_import_line = any(kw in line_lower for kw in ['import', 'require', 'use', 'from', 'include'])

                if is_import_line:
                    # For namespace imports like 'import * as moduleName from', verify it matches
                    if module_prefix and search_term == module_prefix:
                        # Check it's a namespace import (import * as X or import X from)
                        namespace_pattern = rf'import\s+\*\s+as\s+{re.escape(module_prefix)}\s+from|import\s+{re.escape(module_prefix)}\s+from'
                        if not re.search(namespace_pattern, line):
                            continue

                    # Try each pattern to extract the path
                    for pattern in all_patterns:
                        match = re.search(pattern, line, re.IGNORECASE)
                        if match:
                            groups = match.groups()
                            # Find the path (usually contains / or . or is multi-part)
                            file_path = None
                            for g in groups:
                                if g and ('/' in g or '.' in g or '\\' in g):
                                    file_path = g
                                    break
                            if not file_path and groups:
                                file_path = groups[-1]

                            if file_path:
                                return {
                                    'found': True,
                                    'handler_name': handler_name,
                                    'import_statement': line.strip(),
                                    'line_number': line_num,
                                    'file_path': file_path
                                }

    return {
        'found': False,
        'handler_name': handler_name,
        'message': f"No import found for '{handler_name}'"
    }


@tool
def detect_routing_style(file_content: str) -> dict:
    """
    Auto-detect the routing framework/style from file content.

    Args:
        file_content (str): Content of a routing or main application file.

    Returns:
        dict: Detected framework with confidence score and evidence.
    """
    content_lower = file_content.lower()
    detections = []

    # Framework detection heuristics
    checks = [
        ("express", ["express()", "app.get(", "app.post(", "router.get(", "app.use("]),
        ("flask", ["@app.route", "from flask", "flask.flask", "blueprint"]),
        ("django", ["from django", "urlpatterns", "path(", "re_path("]),
        ("fastapi", ["from fastapi", "fastapi()", "@app.get(", "@router.get("]),
        ("spring", ["@getmapping", "@postmapping", "@requestmapping", "@restcontroller"]),
        ("laravel", ["route::get", "route::post", "->middleware(", "illuminate\\routing"]),
        ("rails", ["rails.application", "resources :", "get '", "root to:"]),
        ("aspnet", ["[httpget", "[httppost", "[route(", "iactionresult", "controllerbase"]),
    ]

    for framework, keywords in checks:
        matches = sum(1 for kw in keywords if kw in content_lower)
        if matches > 0:
            confidence = min(matches / len(keywords) * 100, 100)
            detections.append({
                "framework": framework,
                "confidence": round(confidence, 1),
                "matched_keywords": matches,
                "total_keywords": len(keywords)
            })

    # Sort by confidence
    detections.sort(key=lambda x: x["confidence"], reverse=True)

    if detections:
        return {
            "detected": True,
            "primary": detections[0]["framework"],
            "confidence": detections[0]["confidence"],
            "all_detections": detections[:3]
        }

    return {
        "detected": False,
        "primary": "generic",
        "confidence": 0,
        "all_detections": []
    }
