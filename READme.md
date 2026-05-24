A Python program that reads a realistic raw-text file (simulating API output),
extracts eight types of structured data using regex, validates safety, and
writes clean JSON output.

How to Run
bash# From the project root
python3 src/main.py
Output is written to output/sample-output.json and a summary is printed to the console.
Requirements: Python3, no external libraries needed.

Project Structure
alu-regex-data-extraction/
├── input/
│   └── raw-text.txt          ← Realistic sample input (newsletter-style text)
├── src/
│   └── main.py               ← All regex patterns, validation logic, extraction
├── output/
│   └── sample-output.json    ← Auto-generated clean results
└── README.md


