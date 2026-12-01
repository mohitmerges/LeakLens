
import re


# ==========================================
# LEAKLENS - SECRET DETECTION ENGINE
# ==========================================

SECRET_PATTERNS = {

    "Hardcoded Password": {
        "pattern": r'''(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*["']([^"'\n]{4,})["']''',
        "severity": "High"
    },

    "API Key": {
        "pattern": r'''(?i)\bapi[_-]?key\b\s*[:=]\s*["']([^"'\n]{8,})["']''',
        "severity": "Critical"
    },

    "Secret Token": {
        "pattern": r'''(?i)\b(?:access[_-]?token|auth[_-]?token|secret[_-]?key)\b\s*[:=]\s*["']([^"'\n]{8,})["']''',
        "severity": "Critical"
    },

    "Database Credential": {
        "pattern": r'''(?i)\b(?:db[_-]?password|database[_-]?password)\b\s*[:=]\s*["']([^"'\n]{4,})["']''',
        "severity": "Critical"
    },

    "AWS Access Key": {
        "pattern": r'\bAKIA[0-9A-Z]{16}\b',
        "severity": "Critical"
    },

    "GitHub Token": {
        "pattern": r'\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b',
        "severity": "Critical"
    },

    "Private Key": {
        "pattern": r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
        "severity": "Critical"
    }
}


def mask_secret(secret):
    """Hide sensitive characters before displaying a finding."""

    if len(secret) <= 4:
        return "*" * len(secret)

    return secret[:2] + "*" * (len(secret) - 4) + secret[-2:]


def detect_secrets(text, file_path="unknown"):
    """Scan text and return detected sensitive information."""

    findings = []

    for line_number, line in enumerate(text.splitlines(), start=1):

        for secret_type, details in SECRET_PATTERNS.items():

            matches = re.finditer(details["pattern"], line)

            for match in matches:

                # Capture the actual secret when the pattern
                # contains a capturing group.
                secret = (
                    match.group(1)
                    if match.lastindex
                    else match.group(0)
                )

                # Ignore common placeholder values.
                if secret.lower() in {
                    "your_password",
                    "your_api_key",
                    "your_token",
                    "example",
                    "changeme",
                    "null",
                    "none"
                }:
                    continue

                findings.append({
                    "type": secret_type,
                    "severity": details["severity"],
                    "file": file_path,
                    "line": line_number,
                    "masked_value": mask_secret(secret),
                    "recommendation": (
                        "Remove the exposed secret and store it "
                        "securely using environment variables. "
                        "Rotate the credential if it is real."
                    )
                })

    return findings


# ==========================================
# TEST THE DETECTION ENGINE
# ==========================================

if __name__ == "__main__":

    sample_code = """
password = "MyFakePassword123"
api_key = "FAKE_API_KEY_123456789"
access_token = "FAKE_TOKEN_123456789"
db_password = "FakeDBPassword456"
aws_key = "AKIAIOSFODNN7EXAMPLE"
"""

    results = detect_secrets(
        sample_code,
        "sample.py"
    )

    print("\n========== LEAKLENS SCAN REPORT ==========\n")

    if results:

        for finding in results:

            print("Type:", finding["type"])
            print("Severity:", finding["severity"])
            print("File:", finding["file"])
            print("Line:", finding["line"])
            print("Detected:", finding["masked_value"])
            print("Recommendation:", finding["recommendation"])
            print("-" * 45)

    else:
        print("No sensitive information detected.")

    print("\nTotal findings:", len(results))
