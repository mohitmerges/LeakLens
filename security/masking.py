
import re


# ==========================================
# LEAKLENS - SECRET MASKING MODULE
# ==========================================


def mask_value(value):
    """Mask sensitive values before displaying them."""

    if not value:
        return ""

    value = str(value)

    if len(value) <= 4:
        return "*" * len(value)

    return (
        value[:2]
        + "*" * (len(value) - 4)
        + value[-2:]
    )


def mask_email(email):
    """Mask an email address."""

    if "@" not in email:
        return mask_value(email)

    username, domain = email.split("@", 1)

    if len(username) <= 2:
        masked_username = "*" * len(username)
    else:
        masked_username = (
            username[0]
            + "*" * (len(username) - 2)
            + username[-1]
        )

    return masked_username + "@" + domain


def mask_text(text):
    """Mask common credential assignments in text."""

    patterns = [
        r'''(?i)(password\s*[:=]\s*)["']([^"'\n]+)["']''',
        r'''(?i)(api[_-]?key\s*[:=]\s*)["']([^"'\n]+)["']''',
        r'''(?i)(access[_-]?token\s*[:=]\s*)["']([^"'\n]+)["']''',
        r'''(?i)(secret[_-]?key\s*[:=]\s*)["']([^"'\n]+)["']'''
    ]

    for pattern in patterns:

        text = re.sub(
            pattern,
            lambda match: (
                match.group(1)
                + '"'
                + mask_value(match.group(2))
                + '"'
            ),
            text
        )

    return text


def sanitize_findings(findings):
    """Create safe copies of findings for reports."""

    safe_findings = []

    for finding in findings:

        safe_finding = finding.copy()

        if "masked_value" in safe_finding:
            safe_finding["masked_value"] = mask_value(
                safe_finding["masked_value"]
            )

        safe_findings.append(safe_finding)

    return safe_findings


# ==========================================
# TEST MASKING MODULE
# ==========================================

if __name__ == "__main__":

    print("\n===== LEAKLENS MASKING TEST =====")

    secret = "MySuperSecretPassword123"

    print("Original:", secret)
    print("Masked:", mask_value(secret))

    email = "mohit@example.com"

    print("\nOriginal Email:", email)
    print("Masked Email:", mask_email(email))

    sample_text = (
        'password = "FakePassword123"\n'
        'api_key = "FAKE_API_KEY_123456789"'
    )

    print("\nOriginal Text:")
    print(sample_text)

    print("\nMasked Text:")
    print(mask_text(sample_text))

    print("\n===== TEST COMPLETED =====")
