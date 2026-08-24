"""Extract text from PDF using pdfplumber."""

import pdfplumber

pdf_path = r"Thesis Report\_MSc_2026__Abdulmoiz_0607.pdf"

try:
    with pdfplumber.open(pdf_path) as pdf:
        total_pages = len(pdf.pages)

        all_text = []
        for i, page in enumerate(pdf.pages, 1):
            text = page.extract_text()
            if text:
                all_text.append(f"\n--- Page {i} ---\n{text}")

        # Save extracted text to file
        output_path = "extracted_thesis_text.txt"
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(all_text))

        print(f"Successfully extracted text from {total_pages} pages")
        print(f"Text saved to: {output_path}")
        print(f"Total characters extracted: {sum(len(t) for t in all_text)}")

except FileNotFoundError:
    print(f"Error: PDF file not found at {pdf_path}")
except Exception as e:
    print(f"Error: {e}")
