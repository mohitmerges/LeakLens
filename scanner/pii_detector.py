
import re


# ==========================================
# LEAKLENS - PII DETECTION ENGINE
# ==========================================


# VERHOEFF ALGORITHM FOR AADHAAR VALIDATION

D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
]

P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
]


def validate_aadhaar(value):

    number = re.sub(r"[\s-]", "", value)

    if not re.fullmatch(r"[2-9][0-9]{11}", number):
        return False

    checksum = 0

    for index, digit in enumerate(reversed(number)):

        checksum = D[checksum][
            P[index % 8][int(digit)]
        ]

    return checksum == 0


# ==========================================
# LUHN ALGORITHM FOR PAYMENT CARDS
# ==========================================

def validate_card(value):

    number = re.sub(r"[\s-]", "", value)

    if not re.fullmatch(r"[0-9]{13,19}", number):
        return False

    if len(set(number)) == 1:
        return False

    total = 0

    for index, digit in enumerate(reversed(number)):

        digit = int(digit)

        if index % 2 == 1:

            digit *= 2

            if digit > 9:
                digit -= 9

        total += digit

    return total % 10 == 0


# ==========================================
# PII DETECTION PATTERNS
# ==========================================

PII_PATTERNS = {

    "Aadhaar Number": {
        "pattern": r"(?<!\w)[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?!\w)",
        "severity": "High",
        "validator": validate_aadhaar,
        "context": r"\b(?:aadhaar|aadhar|uidai|uid)\b"
    },

    "PAN Card Number": {
        "pattern": r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b",
        "severity": "High",
        "validator": None,
        "context": r"\b(?:pan|permanent account number)\b"
    },

    "Credit/Debit Card Number": {
        "pattern": r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![ -]?[0-9])",
        "severity": "High",
        "validator": validate_card,
        "context": r"\b(?:credit|debit|card|visa|mastercard|rupay)\b"
    },

    "Passport Number": {
        "pattern": r"\b[A-Z][0-9]{7}\b",
        "severity": "High",
        "validator": None,
        "context": r"\bpassport\b"
    },

    "Bank Account Number": {
        "pattern": r"(?i)\b(?:bank[ _-]*account|account[ _-]*(?:number|no)|a/c[ _-]*no)\s*[.:=]?\s*[\"']?([0-9]{9,18})(?![0-9])",
        "severity": "High",
        "validator": None,
        "context": None
    },

    "Email Address": {
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "severity": "Low",
        "validator": None,
        "context": None
    },

    "Mobile Number": {
        "pattern": r"(?<!\w)(?:\+91[ -]?)?[6-9][0-9]{9}(?!\w)",
        "severity": "Low",
        "validator": None,
        "context": r"\b(?:mobile|phone|contact|telephone|whatsapp)\b"
    }
}


# ==========================================
# PII MASKING
# ==========================================

def mask_pii(value, pii_type):

    if pii_type == "Email Address":

        username, domain = value.split("@", 1)

        return "*" * len(username) + "@***"

    clean_value = re.sub(r"[\s-]", "", value)

    if pii_type in {
        "Aadhaar Number",
        "Credit/Debit Card Number",
        "Bank Account Number"
    }:

        return "*" * (len(clean_value) - 4) + clean_value[-4:]

    if len(clean_value) <= 4:

        return "*" * len(clean_value)

    return "*" * (len(clean_value) - 2) + clean_value[-2:]


# ==========================================
# SECURITY RECOMMENDATIONS
# ==========================================

PII_RECOMMENDATIONS = {

    "Aadhaar Number":
        "Remove or redact Aadhaar information before sharing.",

    "PAN Card Number":
        "Restrict access and redact PAN information.",

    "Credit/Debit Card Number":
        "Remove exposed payment card details and review access.",

    "Passport Number":
        "Redact passport details before distributing documents.",

    "Bank Account Number":
        "Protect bank account details using access controls.",

    "Email Address":
        "Review whether sharing this email address is necessary.",

    "Mobile Number":
        "Remove personal contact details if sharing is unauthorized."
}


# ==========================================
# MAIN PII DETECTION FUNCTION
# ==========================================

def detect_pii(text, file_path="unknown"):

    findings = []

    seen = set()

    for line_number, line in enumerate(
        text.splitlines(), start=1
    ):

        for pii_type, details in PII_PATTERNS.items():

            context = details["context"]

            # Require relevant context for ambiguous patterns
            if context and not re.search(
                context, line, re.IGNORECASE
            ):
                continue

            matches = re.finditer(
                details["pattern"], line
            )

            for match in matches:

                value = (
                    match.group(1)
                    if match.lastindex
                    else match.group(0)
                )

                validator = details["validator"]

                # Validate checksum where applicable
                if validator and not validator(value):
                    continue

                unique_key = (
                    pii_type,
                    line_number,
                    value
                )

                if unique_key in seen:
                    continue

                seen.add(unique_key)

                findings.append({

                    "type": pii_type,

                    "severity": details["severity"],

                    "file": file_path,

                    "line": line_number,

                    "masked_value": mask_pii(
                        value, pii_type
                    ),

                    "recommendation":
                        PII_RECOMMENDATIONS[pii_type]

                })

    return findings


# ==========================================
# TEST THE PII DETECTION ENGINE
# ==========================================

if __name__ == "__main__":

    sample_text = """
    PAN Number: ABCPA1234F
    Card Number: 4111 1111 1111 1111
    Passport Number: A1234567
    Bank Account Number: 123456789012
    Email: demo@example.com
    Mobile Number: 9876543210
    """

    results = detect_pii(
        sample_text,
        "sample.txt"
    )

    print("\n========== LEAKLENS PII REPORT ==========\n")

    for finding in results:

        print("Type:", finding["type"])
        print("Severity:", finding["severity"])
        print("File:", finding["file"])
        print("Line:", finding["line"])
        print("Detected:", finding["masked_value"])
        print("Recommendation:", finding["recommendation"])
        print("-" * 45)

    print("\nTotal PII findings:", len(results))
