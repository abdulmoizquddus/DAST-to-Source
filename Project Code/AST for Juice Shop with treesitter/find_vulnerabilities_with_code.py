import json

def load_source_file(filepath):
    """Load source file as list of lines"""
    try:
        with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
            return f.readlines()
    except:
        return []

def get_code_snippet(source_lines, start_row, end_row, context_lines=3):
    """
    Get code snippet with context
    
    Args:
        source_lines: List of source code lines
        start_row: Starting line number (0-indexed)
        end_row: Ending line number (0-indexed)
        context_lines: Number of lines before/after to show
    
    Returns:
        Formatted code snippet with line numbers
    """
    # Add context
    snippet_start = max(0, start_row - context_lines)
    snippet_end = min(len(source_lines), end_row + context_lines + 1)
    
    snippet = []
    for i in range(snippet_start, snippet_end):
        line_num = i + 1  # 1-indexed for display
        prefix = ">>> " if start_row <= i <= end_row else "    "
        snippet.append(f"{prefix}{line_num:4d} | {source_lines[i].rstrip()}")
    
    return '\n'.join(snippet)

def find_sql_injection(node, filepath, source_lines, results):
    """
    Recursively find SQL injection patterns and trace to code
    """
    # Check if this is a database query
    if node['type'] == 'call_expression':
        node_text = node.get('text', '').lower()
        
        # Check for database functions
        if any(func in node_text for func in ['query', 'execute', 'findall', 'findone', 'mysqli_query', 'mysql_query']):
            # Check if using string concatenation or template literals
            if '$' in node_text or '+' in node_text or '${' in node_text:
                results.append({
                    'type': 'SQL Injection',
                    'severity': 'CRITICAL',
                    'file': filepath,
                    'line': node['start']['row'] + 1,
                    'node_type': node['type'],
                    'snippet': get_code_snippet(
                        source_lines,
                        node['start']['row'],
                        node['end']['row']
                    )
                })
    
    # Recurse through children
    for child in node.get('children', []):
        find_sql_injection(child, filepath, source_lines, results)

def find_xss_vulnerabilities(node, filepath, source_lines, results):
    """
    Find XSS vulnerabilities (innerHTML, unsanitized echo, etc.)
    """
    if node['type'] == 'assignment_expression':
        node_text = node.get('text', '')
        
        # Check for innerHTML assignment
        if 'innerHTML' in node_text:
            results.append({
                'type': 'XSS (innerHTML)',
                'severity': 'HIGH',
                'file': filepath,
                'line': node['start']['row'] + 1,
                'node_type': node['type'],
                'snippet': get_code_snippet(
                    source_lines,
                    node['start']['row'],
                    node['end']['row']
                )
            })
    
    # For PHP - check echo statements
    if node['type'] == 'echo_statement':
        node_text = node.get('text', '')
        
        # Check if echoing user input
        if any(var in node_text for var in ['$_GET', '$_POST', '$_REQUEST']):
            results.append({
                'type': 'XSS (echo user input)',
                'severity': 'HIGH',
                'file': filepath,
                'line': node['start']['row'] + 1,
                'node_type': node['type'],
                'snippet': get_code_snippet(
                    source_lines,
                    node['start']['row'],
                    node['end']['row']
                )
            })
    
    # Recurse
    for child in node.get('children', []):
        find_xss_vulnerabilities(child, filepath, source_lines, results)

def find_eval_usage(node, filepath, source_lines, results):
    """
    Find dangerous eval() usage
    """
    if node['type'] == 'call_expression':
        # Check if function name is 'eval'
        for child in node.get('children', []):
            if child['type'] in ['identifier', 'name'] and child.get('text', '') == 'eval':
                results.append({
                    'type': 'Code Injection (eval)',
                    'severity': 'CRITICAL',
                    'file': filepath,
                    'line': node['start']['row'] + 1,
                    'node_type': node['type'],
                    'snippet': get_code_snippet(
                        source_lines,
                        node['start']['row'],
                        node['end']['row']
                    )
                })
                break
    
    # Recurse
    for child in node.get('children', []):
        find_eval_usage(child, filepath, source_lines, results)

# Main analysis
def analyze_codebase(ast_json_file):
    """
    Analyze entire codebase and show vulnerabilities with source code
    """
    print(f"Loading JSON file with UTF-8 encoding...")
    
    # FIX: Add encoding='utf-8' here
    with open(ast_json_file, 'r', encoding='utf-8') as f:
        asts = json.load(f)
    
    print(f"✅ Loaded {len(asts)} files from JSON\n")
    
    all_results = []
    files_analyzed = 0
    
    for filepath, data in asts.items():
        files_analyzed += 1
        if files_analyzed % 50 == 0:
            print(f"Analyzing [{files_analyzed}/{len(asts)}]...")
        
        # Load source code
        source_lines = load_source_file(filepath)
        if not source_lines:
            continue
        
        # Handle both JSON formats:
        # Format 1 (multi-language): {'language': '...', 'ast': {...}}
        # Format 2 (single-language): {...} (direct AST)
        if isinstance(data, dict) and 'ast' in data:
            # Multi-language format
            ast = data['ast']
        else:
            # Single-language format (direct AST)
            ast = data
        
        # Find vulnerabilities
        find_sql_injection(ast, filepath, source_lines, all_results)
        find_xss_vulnerabilities(ast, filepath, source_lines, all_results)
        find_eval_usage(ast, filepath, source_lines, all_results)
    
    # Print report
    print(f"\n{'='*80}")
    print(f"VULNERABILITY REPORT WITH SOURCE CODE")
    print(f"{'='*80}")
    print(f"Files analyzed: {files_analyzed}")
    print(f"Vulnerabilities found: {len(all_results)}")
    print(f"{'='*80}\n")
    
    # Group by severity
    by_severity = {'CRITICAL': [], 'HIGH': [], 'MEDIUM': [], 'LOW': []}
    for result in all_results:
        by_severity[result['severity']].append(result)
    
    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        issues = by_severity[severity]
        if not issues:
            continue
        
        print(f"\n{'#'*80}")
        print(f"# {severity} - {len(issues)} issue(s)")
        print(f"{'#'*80}\n")
        
        for i, result in enumerate(issues, 1):
            print(f"[{severity}-{i}] {result['type']}")
            print(f"File: {result['file']}")
            print(f"Line: {result['line']}")
            print(f"Node Type: {result['node_type']}")
            print(f"\nSource Code:")
            print(result['snippet'])
            print(f"\n{'-'*80}\n")
    
    print(f"\n{'='*80}")
    print(f"SUMMARY")
    print(f"{'='*80}")
    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        count = len(by_severity[severity])
        if count > 0:
            print(f"{severity}: {count}")
    print(f"{'='*80}\n")
    
    # Save results to file
    output_file = ast_json_file.replace('.json', '_vulnerabilities.json')
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)
    print(f"✅ Vulnerability report saved to: {output_file}\n")

# Run analysis
if __name__ == "__main__":
    import sys
    
    json_file = '../AST for DVWA with treesitter/juice_shop_ts_js_asts.json'
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    
    print(f"Loading ASTs from: {json_file}\n")
    analyze_codebase(json_file)