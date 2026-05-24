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
Data Type     Notes
Emails       All valid emails + ALU sub-categories (official / alumni / SI)
URLs         HTTP/HTTPS only — rejects javascript: scheme
Phone numbers International formats (+250, +1, +230)
Credit cards  Visa, Mastercard, Amex — validated with Luhn algorithm
Times        12-hour (AM/PM) and 24-hour formats
HTML tags    Opening, closing, and self-closing tags
Hashtags     Standard #word format
Currency     USD ($) and Rwandan Franc (RWF)

