


import re
import json
import os

#  Load input 
INPUT_FILE  = os.path.join(os.path.dirname(__file__), "../input/raw-text.txt")
OUTPUT_FILE = os.path.join(os.path.dirname(__file__), "../output/sample-output.json")

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    raw_text = f.read()



#  SECURITY HELPERS


# Characters that suggest scripting attacks
DANGEROUS_PATTERNS = re.compile(
    r"(<script|</script|alert\(|javascript:|--|'.*OR.*'|"
    r"DROP\s+TABLE|SELECT\s+\*|UNION\s+SELECT)",
    re.IGNORECASE
)

def is_safe(value: str) -> bool:
    """Return False if the value contains any suspicious/malicious content."""
    return not bool(DANGEROUS_PATTERNS.search(value))

def mask_card(card_number: str) -> str:
    """
    Mask all but the last 4 digits of a credit card number.
    e.g.  4111 1111 1111 1111  →  **** **** **** 1111
    Security: We never log or store full card numbers.
    """
    digits_only = re.sub(r"\D", "", card_number)   # strip spaces/dashes
    masked = "*" * (len(digits_only) - 4) + digits_only[-4:]
    # Reformat as groups of 4
    return " ".join(masked[i:i+4] for i in range(0, len(masked), 4))

def mask_email(email: str) -> str:
    """
    Partially mask an email address for safe output.
    e.g.  john.doe@alumni.alueducation.com  →  jo**@alumni.alueducation.com
    Security: Reduces unnecessary personal-data exposure in logs/output.
    """
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        return f"{'*' * len(local)}@{domain}"
    return f"{local[:2]}{'*' * (len(local) - 2)}@{domain}"



#  REGEX PATTERNS


# 1. EMAIL ADDRESSES
# Matches standard emails: local-part@domain.tld
# local-part: letters, digits, dots, hyphens, underscores, plus signs
# domain:     letters/digits/hyphens, followed by a dot and 2-10 letter TLD
EMAIL_PATTERN = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,10}\b"
)

# ALU-specific email validators (subsets of the general pattern)
# Only accept well-formed addresses ending with an official ALU domain.
ALU_OFFICIAL_PATTERN  = re.compile(r"\b[a-zA-Z0-9._%+\-]+@alueducation\.com\b")
ALU_ALUMNI_PATTERN    = re.compile(r"\b[a-zA-Z0-9._%+\-]+@alumni\.alueducation\.com\b")
ALU_SI_PATTERN        = re.compile(r"\b[a-zA-Z0-9._%+\-]+@si\.alueducation\.com\b")


# 2. URLS
# Matches http/https URLs; stops at whitespace or common punctuation
# Deliberately rejects javascript: pseudo-URLs (handled in is_safe()).
URL_PATTERN = re.compile(
    r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"
)


# 3. PHONE NUMBERS
# Handles multiple real-world formats:
#   +250 788 123 456   (international with spaces)
#   +1 (800) 555-0199  (North-American style)
#   +230 5 987 6543    (Mauritius)
#   250-788-000-111    (dashes)
# Must start with an optional + and country code (1-3 digits).
PHONE_PATTERN = re.compile(
    r"\+?\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{3,4}"
)


# 4. CREDIT CARD NUMBERS
# Matches 16-digit cards (Visa/MC) and 15-digit Amex.
# Accepts groups separated by spaces OR dashes.
# Visa:  starts with 4    
# MC:    starts with 5   
# Amex:  starts with 3    
CARD_PATTERN = re.compile(
    r"\b(?:"
    r"4\d{3}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}"   # Visa  (16-digit)
    r"|5\d{3}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}"   # MC    (16-digit)
    r"|3[47]\d{2}[\s]\d{6}[\s]\d{5}"               # Amex  (15-digit)
    r")\b"
)

def luhn_check(card_str: str) -> bool:
    """
    Luhn algorithm — the industry-standard checksum for card numbers.
    Returns True only for mathematically valid card numbers.
    This catches typos and randomly invented numbers.
    """
    digits = [int(d) for d in re.sub(r"\D", "", card_str)]
    digits.reverse()
    total = 0
    for i, digit in enumerate(digits):
        if i % 2 == 1:           # double every second digit
            digit *= 2
            if digit > 9:
                digit -= 9       # subtract 9 if result is two digits
        total += digit
    return total % 10 == 0


# 5. TIME (12-hour and 24-hour)
# 12-hour: 1-12 : 00-59 followed by AM/PM  
# 24-hour: 00-23 : 00-59                   
TIME_PATTERN = re.compile(
    r"\b(?:"
    r"(?:0?[1-9]|1[0-2]):[0-5]\d\s?[APap][Mm]"   # 12-hour
    r"|(?:[01]?\d|2[0-3]):[0-5]\d"                 # 24-hour
    r")\b"
)



HTML_TAG_PATTERN = re.compile(
    r"</?[a-zA-Z][a-zA-Z0-9]*(?:\s[^<>]*)?\s*/?>"
)



# A hashtag: # followed by letters/digits/underscores (no spaces).
HASHTAG_PATTERN = re.compile(r"#[a-zA-Z0-9_]+")



# Examples: $150.00   $0.00   RWF 200,000   RWF 233,800
CURRENCY_PATTERN = re.compile(
    r"(?:\$\d{1,3}(?:,\d{3})*(?:\.\d{2})?|RWF\s?\d{1,3}(?:,\d{3})*)"
)




def extract_emails(text):
    """Extract and classify all valid, safe email addresses."""
    raw = EMAIL_PATTERN.findall(text)
    results = {"all": [], "alu_official": [], "alu_alumni": [], "alu_si": []}

    for email in raw:
        if not is_safe(email):
            print(f"  [BLOCKED - unsafe email]: {email}")
            continue

        masked = mask_email(email)
        results["all"].append(masked)

        # Classify into ALU sub-categories
        if ALU_SI_PATTERN.match(email):          # check SI first (most specific)
            results["alu_si"].append(masked)
        elif ALU_ALUMNI_PATTERN.match(email):    # then alumni
            results["alu_alumni"].append(masked)
        elif ALU_OFFICIAL_PATTERN.match(email):  # then general official
            results["alu_official"].append(masked)

    return results


def extract_urls(text):
    """Extract valid HTTP/HTTPS URLs, reject javascript: and other unsafe schemes."""
    raw = URL_PATTERN.findall(text)
    safe_urls = []
    for url in raw:
        if not is_safe(url):
            print(f"  [BLOCKED - unsafe URL]: {url}")
            continue
        safe_urls.append(url)
    return safe_urls


def extract_phones(text):
    """Extract phone numbers that are at least 7 digits long."""
    raw = PHONE_PATTERN.findall(text)
    valid = []
    for phone in raw:
        digit_count = len(re.sub(r"\D", "", phone))
        if digit_count >= 7:
            valid.append(phone.strip())
    return valid


def extract_cards(text):
    """
    Extract credit card numbers, run Luhn validation,
    then mask them before storing.
    Security: full card numbers are NEVER written to output.
    """
    raw = CARD_PATTERN.findall(text)
    valid_cards = []
    for card in raw:
        if not is_safe(card):
            print(f"  [BLOCKED - unsafe card input]")
            continue
        if luhn_check(card):
            valid_cards.append(mask_card(card))
        else:
            print(f"  [INVALID - failed Luhn check]: {mask_card(card)}")
    return valid_cards


def extract_times(text):
    return TIME_PATTERN.findall(text)


def extract_html_tags(text):
    return HTML_TAG_PATTERN.findall(text)


def extract_hashtags(text):
    return HASHTAG_PATTERN.findall(text)


def extract_currency(text):
    return CURRENCY_PATTERN.findall(text)




if __name__ == "__main__":
    print("=" * 55)
    print("  ALU Regex Data Extractor — running...")
    print("=" * 55)

    results = {
        "emails":       extract_emails(raw_text),
        "urls":         extract_urls(raw_text),
        "phone_numbers": extract_phones(raw_text),
        "credit_cards": extract_cards(raw_text),
        "times":        extract_times(raw_text),
        "html_tags":    extract_html_tags(raw_text),
        "hashtags":     extract_hashtags(raw_text),
        "currency":     extract_currency(raw_text),
    }

    # Write structured JSON output
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as out:
        json.dump(results, out, indent=2)

    print("\n✔  Extraction complete.")
    print(f"✔  Output written to: {OUTPUT_FILE}\n")

    # Print a summary to the console
    print("Summary ")
    for key, value in results.items():
        if isinstance(value, dict):
            print(f"  {key}:")
            for sub_key, sub_val in value.items():
                print(f"      {sub_key}: {len(sub_val)} found")
        else:
            print(f"  {key}: {len(value)} found")
    print("")
