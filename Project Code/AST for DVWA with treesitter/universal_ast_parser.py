from tree_sitter_languages import get_parser
import os
import json
import argparse

class UniversalASTParser:
    """
    Universal AST parser that works with any programming language
    supported by tree-sitter-languages
    """
    
    # Language to file extension mapping
    LANGUAGE_EXTENSIONS = {
        'php': ['.php'],
        'python': ['.py'],
        'javascript': ['.js', '.jsx'],
        'typescript': ['.ts', '.tsx'],
        'java': ['.java'],
        'c': ['.c', '.h'],
        'cpp': ['.cpp', '.cc', '.cxx', '.hpp', '.hh'],
        'rust': ['.rs'],
        'go': ['.go'],
        'ruby': ['.rb'],
        'c_sharp': ['.cs'],
        'swift': ['.swift'],
        'kotlin': ['.kt'],
        'scala': ['.scala'],
        'perl': ['.pl', '.pm'],
        'bash': ['.sh', '.bash'],
        'sql': ['.sql'],
        'html': ['.html', '.htm'],
        'css': ['.css'],
        'json': ['.json'],
        'yaml': ['.yaml', '.yml'],
        'xml': ['.xml'],
        'r': ['.r', '.R'],
        'lua': ['.lua'],
        'haskell': ['.hs'],
        'ocaml': ['.ml', '.mli'],
        'elixir': ['.ex', '.exs'],
        'dart': ['.dart'],
    }
    
    def __init__(self, language):
        """
        Initialize parser for a specific language
        
        Args:
            language: Language name (e.g., 'php', 'python', 'typescript')
        """
        self.language = language
        self.parser = get_parser(language)
        self.extensions = self.LANGUAGE_EXTENSIONS.get(language, [])
        print(f"✅ Initialized {language} parser")
        print(f"   File extensions: {', '.join(self.extensions)}")
    
    def node_to_dict(self, node, max_text_length=100):
        """
        Convert a tree-sitter node to a dictionary recursively
        
        Args:
            node: Tree-sitter node
            max_text_length: Maximum length of text to include
        
        Returns:
            Dictionary representation of the node
        """
        return {
            'type': node.type,
            'start': {
                'row': node.start_point[0],
                'col': node.start_point[1]
            },
            'end': {
                'row': node.end_point[0],
                'col': node.end_point[1]
            },
            'text': node.text.decode('utf-8', errors='replace')[:max_text_length],
            'children': [self.node_to_dict(child, max_text_length) for child in node.children]
        }
    
    def parse_file(self, filepath):
        """
        Parse a single file and return its AST
        
        Args:
            filepath: Path to the file
        
        Returns:
            Dictionary representation of AST or None if failed
        """
        try:
            with open(filepath, 'rb') as f:
                code = f.read()
            
            tree = self.parser.parse(code)
            return self.node_to_dict(tree.root_node)
        except Exception as e:
            print(f"⚠️  Error parsing {filepath}: {str(e)[:50]}")
            return None
    
    def parse_directory(self, directory, exclude_dirs=None):
        """
        Parse all files in a directory recursively
        
        Args:
            directory: Root directory to parse
            exclude_dirs: List of directory names to exclude
        
        Returns:
            Dictionary mapping filepaths to their ASTs
        """
        if exclude_dirs is None:
            exclude_dirs = ['node_modules', 'vendor', '.git', '__pycache__', 
                          'venv', 'env', 'dist', 'build', 'target']
        
        asts = {}
        skipped = []
        parsed_count = 0
        
        print(f"\n{'='*70}")
        print(f"Parsing {self.language} files in: {directory}")
        print(f"{'='*70}\n")
        
        for root, dirs, files in os.walk(directory):
            # Remove excluded directories from the walk
            dirs[:] = [d for d in dirs if d not in exclude_dirs]
            
            for file in files:
                # Check if file has the correct extension
                if not any(file.endswith(ext) for ext in self.extensions):
                    continue
                
                filepath = os.path.join(root, file)
                
                # Try to parse the file
                ast = self.parse_file(filepath)
                
                if ast is not None:
                    asts[filepath] = ast
                    parsed_count += 1
                    print(f"✅ [{parsed_count}] Parsed: {filepath}")
                else:
                    skipped.append(filepath)
        
        print(f"\n{'='*70}")
        print(f"📊 Parsing Summary")
        print(f"{'='*70}")
        print(f"Total files parsed: {len(asts)}")
        print(f"Files skipped: {len(skipped)}")
        print(f"{'='*70}\n")
        
        if skipped and len(skipped) <= 10:
            print("Skipped files:")
            for filepath in skipped:
                print(f"  - {filepath}")
            print()
        
        return asts, skipped
    
    def save_to_json(self, asts, output_file):
        """
        Save ASTs to a JSON file
        
        Args:
            asts: Dictionary of ASTs
            output_file: Output JSON filename
        """
        print(f"Saving {len(asts)} ASTs to {output_file}...")
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(asts, f, indent=2, ensure_ascii=False)
        
        # Get file size
        file_size = os.path.getsize(output_file)
        size_mb = file_size / (1024 * 1024)
        
        print(f"✅ Successfully saved to {output_file}")
        print(f"   File size: {size_mb:.2f} MB")
    
    def parse_and_save(self, directory, output_file, exclude_dirs=None):
        """
        Complete workflow: parse directory and save to JSON
        
        Args:
            directory: Directory to parse
            output_file: Output JSON filename
            exclude_dirs: Directories to exclude
        """
        asts, skipped = self.parse_directory(directory, exclude_dirs)
        
        if asts:
            self.save_to_json(asts, output_file)
            return True
        else:
            print("❌ No files were parsed successfully")
            return False


def main():
    """
    Main function with command-line interface
    """
    parser = argparse.ArgumentParser(
        description='Universal AST Parser - Parse any codebase into AST JSON',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Parse PHP codebase (DVWA)
  python universal_ast_parser.py --language php --directory DVWA --output dvwa_asts.json

  # Parse TypeScript codebase (Juice Shop)
  python universal_ast_parser.py --language typescript --directory juice-shop-master --output juice_shop_asts.json

  # Parse Python codebase
  python universal_ast_parser.py --language python --directory my-python-project --output python_asts.json

  # Parse with custom exclusions
  python universal_ast_parser.py --language java --directory my-java-app --output java_asts.json --exclude build target .idea

Supported languages:
  php, python, javascript, typescript, java, c, cpp, rust, go, ruby, c_sharp,
  swift, kotlin, scala, perl, bash, sql, html, css, json, yaml, xml, r, lua,
  haskell, ocaml, elixir, dart
        """
    )
    
    parser.add_argument(
        '--language', '-l',
        required=True,
        help='Programming language (e.g., php, python, typescript, java)'
    )
    
    parser.add_argument(
        '--directory', '-d',
        required=True,
        help='Directory containing the codebase to parse'
    )
    
    parser.add_argument(
        '--output', '-o',
        required=True,
        help='Output JSON file path (e.g., output_asts.json)'
    )
    
    parser.add_argument(
        '--exclude', '-e',
        nargs='*',
        default=None,
        help='Additional directories to exclude (default: node_modules, vendor, .git, etc.)'
    )
    
    args = parser.parse_args()
    
    # Validate inputs
    if not os.path.exists(args.directory):
        print(f"❌ Error: Directory '{args.directory}' does not exist")
        return
    
    if not os.path.isdir(args.directory):
        print(f"❌ Error: '{args.directory}' is not a directory")
        return
    
    # Create parser
    try:
        ast_parser = UniversalASTParser(args.language)
    except Exception as e:
        print(f"❌ Error initializing parser for '{args.language}': {e}")
        print(f"\nMake sure '{args.language}' is a supported language")
        return
    
    # Parse and save
    success = ast_parser.parse_and_save(
        args.directory,
        args.output,
        exclude_dirs=args.exclude
    )
    
    if success:
        print(f"\n🎉 Success! ASTs saved to {args.output}")
    else:
        print(f"\n❌ Failed to parse codebase")


if __name__ == "__main__":
    main()