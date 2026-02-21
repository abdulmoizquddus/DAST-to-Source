from tree_sitter_languages import get_language, get_parser

# Get parsers directly
typescript_parser = get_parser('typescript')
javascript_parser = get_parser('javascript')

print("✅ Parsers loaded successfully!")
print(f"TypeScript parser: {typescript_parser}")
print(f"JavaScript parser: {javascript_parser}")