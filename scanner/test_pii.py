
from scanner.pii_detector import (
    detect_pii,
    validate_aadhaar,
    validate_card
)


# ==========================================
# LEAKLENS - PII ACCURACY TESTING
# ==========================================

# Standard Verhoeff algorithm test vector
assert validate_aadhaar("123456789012") is False

# Generate a synthetic checksum-valid Aadhaar candidate.
# This does not verify that it is an issued Aadhaar number.
prefix = "23456789012"

valid_aadhaar = next(
    prefix + str(digit)
    for digit in range(10)
    if validate_aadhaar(prefix + str(digit))
)

invalid_aadhaar = (
    valid_aadhaar[:-1]
    + str((int(valid_aadhaar[-1]) + 1) % 10)
)


TEST_CASES = [

    (
        "Valid Aadhaar checksum",
        f"Aadhaar Number: {valid_aadhaar}",
        "Aadhaar Number",
        True
    ),

    (
        "Invalid Aadhaar checksum",
        f"Aadhaar Number: {invalid_aadhaar}",
        "Aadhaar Number",
        False
    ),

    (
        "Aadhaar without context",
        valid_aadhaar,
        "Aadhaar Number",
        False
    ),

    (
        "Valid payment card test number",
        "Card Number: 4111 1111 1111 1111",
        "Credit/Debit Card Number",
        True
    ),

    (
        "Invalid payment card number",
        "Card Number: 4111 1111 1111 1112",
        "Credit/Debit Card Number",
        False
    ),

    (
        "Repeated zero card number",
        "Card Number: 0000000000000000",
        "Credit/Debit Card Number",
        False
    ),

    (
        "Valid PAN format",
        "PAN Number: ABCPA1234F",
        "PAN Card Number",
        True
    ),

    (
        "Invalid PAN format",
        "PAN Number: ABC123",
        "PAN Card Number",
        False
    ),

    (
        "Passport with context",
        "Passport Number: A1234567",
        "Passport Number",
        True
    ),

    (
        "Ordinary product identifier",
        "Product ID: A1234567",
        "Passport Number",
        False
    ),

    (
        "Bank account with context",
        "Bank Account Number: 123456789012",
        "Bank Account Number",
        True
    ),

    (
        "Ordinary numeric identifier",
        "Order ID: 123456789012",
        "Bank Account Number",
        False
    ),

    (
        "Valid email address",
        "Email: demo@example.com",
        "Email Address",
        True
    ),

    (
        "Invalid email address",
        "Email: demo@example",
        "Email Address",
        False
    ),

    (
        "Mobile number with context",
        "Mobile Number: 9876543210",
        "Mobile Number",
        True
    ),

    (
        "Mobile number without context",
        "Order ID: 9876543210",
        "Mobile Number",
        False
    )
]


# ==========================================
# EXECUTE ALL TEST CASES
# ==========================================

passed = 0
failed = 0

print("\n==========================================")
print("      LEAKLENS PII SECURITY TESTING")
print("==========================================\n")

for name, text, expected_type, expected in TEST_CASES:

    findings = detect_pii(
        text,
        "test_sample.txt"
    )

    detected = any(
        finding["type"] == expected_type
        for finding in findings
    )

    if detected == expected:

        passed += 1
        print(f"[PASS] {name}")

    else:

        failed += 1
        print(f"[FAIL] {name}")
        print("       Expected:", expected)
        print("       Actual:", detected)


# ==========================================
# CLEAN FILE TEST
# ==========================================

clean_text = """
Welcome to LeakLens.
This document contains ordinary information.
The project was completed successfully.
Total items: 150
"""

if not detect_pii(clean_text, "clean.txt"):

    passed += 1
    print("[PASS] Clean document")

else:

    failed += 1
    print("[FAIL] Clean document")


# ==========================================
# FINAL TEST SUMMARY
# ==========================================

total = passed + failed

success_rate = (passed / total) * 100

print("\n==========================================")
print("             TEST SUMMARY")
print("==========================================")

print("Total Tests:", total)
print("Passed:", passed)
print("Failed:", failed)
print(f"Test Pass Rate: {success_rate:.2f}%")

print("==========================================")

if failed:
    raise SystemExit(1)
