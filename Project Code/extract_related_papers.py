"""Extract text from all related papers PDFs using pdfplumber."""

import pdfplumber
import os

papers_dir = r"Thesis Report\Related Papers"
output_dir = r"Thesis Report\Related Papers\extracted_text"

os.makedirs(output_dir, exist_ok=True)

pdf_files = [
    "LLM-Driven_Automated_Penetration_Testing_Architectures_Benchmarks_and_Safety_Considerations.pdf",
    "Leveraging_LLM_Agents_for_Autonomous_Web_Penetration_Testing_Targeting_SQL_Injection_Vulnerability.pdf",
    "LSAST Enhancing Cybersecurity throught LLM-supported Static Application Security Testing.pdf",
    "Integration of Large Language Models (LLMs) and Static Analysis for Improving the efficacy of Security Vulnerability Detection in Source Code.pdf",
    "Towards_Explainable_Vulnerability_Detection_With_Large_Language_Models.pdf",
    "Vulnerability_Detection_with_Code_Language_Models_How_Far_are_We.pdf"
]

for pdf_file in pdf_files:
    pdf_path = os.path.join(papers_dir, pdf_file)
    output_filename = pdf_file.replace(".pdf", ".txt")
    output_path = os.path.join(output_dir, output_filename)

    print(f"\nProcessing: {pdf_file}")

    try:
        with pdfplumber.open(pdf_path) as pdf:
            total_pages = len(pdf.pages)

            all_text = []
            for i, page in enumerate(pdf.pages, 1):
                text = page.extract_text()
                if text:
                    all_text.append(f"\n--- Page {i} ---\n{text}")

            with open(output_path, "w", encoding="utf-8") as f:
                f.write("\n".join(all_text))

            print(f"  - Extracted {total_pages} pages")
            print(f"  - Saved to: {output_path}")

    except FileNotFoundError:
        print(f"  - ERROR: File not found")
    except Exception as e:
        print(f"  - ERROR: {e}")

print("\nDone!")
