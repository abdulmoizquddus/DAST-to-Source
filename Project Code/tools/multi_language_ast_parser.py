from tree_sitter_languages import get_parser
import os
import json
import argparse

class MultiLanguageASTParser:
    """
    Multi-language AST parser that can handle projects with multiple languages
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
    
    def __init__(self, languages):
        """
        Initialize parsers for multiple languages
        
        Args:
            languages: List of language names or single language string
        """
        # Convert single language to list
        if isinstance(languages, str):
            languages = [languages]
        
        self.languages = languages
        self.parsers = {}
        self.extension_to_language = {}
        
        # Initialize parser for each language
        for lang in languages:
            try:
                self.parsers[lang] = get_parser(lang)
                extensions = self.LANGUAGE_EXTENSIONS.get(lang, [])
                
                # Map extensions to language
                for ext in extensions:
                    self.extension_to_language[ext] = lang
                
                print(f"✅ Initialized {lang} parser")
                print(f"   Extensions: {', '.join(extensions)}")
            except Exception as e:
                print(f"⚠️  Failed to initialize {lang} parser: {e}")
        
        if not self.parsers:
            raise Exception("No parsers were successfully initialized")
        
        print(f"\n📋 Total parsers loaded: {len(self.parsers)}")
        print(f"📋 Total extensions supported: {len(self.extension_to_language)}")
    
    def get_language_for_file(self, filepath):
        """
        Determine which language parser to use based on file extension
        
        Args:
            filepath: Path to the file
        
        Returns:
            Language name or None
        """
        _, ext = os.path.splitext(filepath)
        return self.extension_to_language.get(ext.lower())
    
    def node_to_dict(self, node, max_text_length=100):
        """
        Convert a tree-sitter node to a dictionary recursively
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
        Parse a single file and return its AST with language info
        
        Returns:
            Tuple of (AST dict, language) or (None, None) if failed
        """
        language = self.get_language_for_file(filepath)
        
        if language is None:
            return None, None
        
        try:
            with open(filepath, 'rb') as f:
                code = f.read()
            
            parser = self.parsers[language]
            tree = parser.parse(code)
            ast_dict = self.node_to_dict(tree.root_node)
            
            return ast_dict, language
        except Exception as e:
            print(f"⚠️  Error parsing {filepath}: {str(e)[:50]}")
            return None, None
    
    def parse_directory(self, directory, exclude_dirs=None):
        """
        Parse all supported files in a directory recursively
        
        Returns:
            Dictionary mapping filepaths to their ASTs (with metadata)
        """
        if exclude_dirs is None:
            exclude_dirs = ['node_modules', 'vendor', '.git', '__pycache__', 
                          'venv', 'env', 'dist', 'build', 'target']
        
        asts = {}
        skipped = []
        stats_by_language = {lang: 0 for lang in self.languages}
        total_parsed = 0
        
        print(f"\n{'='*70}")
        print(f"Parsing directory: {directory}")
        print(f"Supported languages: {', '.join(self.languages)}")
        print(f"{'='*70}\n")
        
        for root, dirs, files in os.walk(directory):
            # Remove excluded directories
            dirs[:] = [d for d in dirs if d not in exclude_dirs]
            
            for file in files:
                filepath = os.path.join(root, file)
                
                # Check if file is supported
                language = self.get_language_for_file(filepath)
                if language is None:
                    continue
                
                # Parse the file
                ast, parsed_lang = self.parse_file(filepath)
                
                if ast is not None:
                    # Store AST with metadata
                    asts[filepath] = {
                        'language': parsed_lang,
                        'ast': ast
                    }
                    stats_by_language[parsed_lang] += 1
                    total_parsed += 1
                    print(f"✅ [{total_parsed}] [{parsed_lang}] {filepath}")
                else:
                    skipped.append(filepath)
        
        print(f"\n{'='*70}")
        print(f"📊 Parsing Summary")
        print(f"{'='*70}")
        print(f"Total files parsed: {total_parsed}")
        print(f"\nBreakdown by language:")
        for lang, count in stats_by_language.items():
            if count > 0:
                print(f"  {lang}: {count} files")
        print(f"\nFiles skipped: {len(skipped)}")
        print(f"{'='*70}\n")
        
        if skipped and len(skipped) <= 10:
            print("Skipped files:")
            for filepath in skipped:
                print(f"  - {filepath}")
            print()
        
        return asts, skipped, stats_by_language
    
    def save_to_json(self, asts, output_file):
        """
        Save ASTs to a JSON file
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
        """
        asts, skipped, stats = self.parse_directory(directory, exclude_dirs)
        
        if asts:
            self.save_to_json(asts, output_file)
            return True, stats
        else:
            print("❌ No files were parsed successfully")
            return False, stats


def main():
    parser = argparse.ArgumentParser(
        description='Multi-Language AST Parser - Parse codebases with multiple languages',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Parse Juice Shop (TypeScript + JavaScript)
  python multi_language_ast_parser.py --languages typescript javascript --directory juice-shop-master --output juice_shop_asts.json

  # Parse DVWA (PHP only)
  python multi_language_ast_parser.py --languages php --directory DVWA --output dvwa_asts.json

  # Parse full-stack project (Python backend + React frontend)
  python multi_language_ast_parser.py --languages python javascript typescript --directory my-project --output project_asts.json

  # Parse with custom exclusions
  python multi_language_ast_parser.py --languages java --directory my-java-app --output java_asts.json --exclude build target .idea

Supported languages:
  php, python, javascript, typescript, java, c, cpp, rust, go, ruby, c_sharp,
  swift, kotlin, scala, perl, bash, sql, html, css, json, yaml, xml, r, lua,
  haskell, ocaml, elixir, dart
        """
    )
    
    parser.add_argument(
        '--languages', '-l',
        required=True,
        nargs='+',
        help='Programming languages to parse (space-separated, e.g., typescript javascript php)'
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
        ast_parser = MultiLanguageASTParser(args.languages)
    except Exception as e:
        print(f"❌ Error initializing parsers: {e}")
        return
    
    # Parse and save
    success, stats = ast_parser.parse_and_save(
        args.directory,
        args.output,
        exclude_dirs=args.exclude
    )
    
    if success:
        print(f"\n🎉 Success! ASTs saved to {args.output}")
        print(f"\n📊 Final Statistics:")
        for lang, count in stats.items():
            if count > 0:
                print(f"   {lang}: {count} files")
    else:
        print(f"\n❌ Failed to parse codebase")


if __name__ == "__main__":
    main()