
import math
from collections import Counter


# ==========================================
# LEAKLENS - ENTROPY ANALYZER
# ==========================================

MIN_SECRET_LENGTH = 20
ENTROPY_THRESHOLD = 4.0


def calculate_entropy(value):
    """Calculate Shannon entropy of a string."""

    if not value:
        return 0.0

    length = len(value)
    frequencies = Counter(value)

    entropy = 0.0

    for count in frequencies.values():

        probability = count / length

        entropy -= probability * math.log2(probability)

    return entropy


def analyze_entropy(text, file_path="unknown"):
    """Find suspicious high-entropy strings."""

    findings = []

    pattern_characters = (
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "0123456789"
        "_-"
    )

    for line_number, line in enumerate(
        text.splitlines(), start=1
    ):

        for word in line.split():

            candidate = word.strip(
                "\"'`;,()[]{}"
            )

            if len(candidate) < MIN_SECRET_LENGTH:
                continue

            if not all(
                char in pattern_characters
                for char in candidate
            ):
                continue

            entropy = calculate_entropy(candidate)

            if entropy >= ENTROPY_THRESHOLD:

                findings.append({
                    "type": "Suspicious High-Entropy String",
                    "severity": "Medium",
                    "file": file_path,
                    "line": line_number,
                    "entropy": round(entropy, 3),
                    "masked_value": (
                        candidate[:2]
                        + "*" * (len(candidate) - 4)
                        + candidate[-2:]
                    ),
                    "recommendation": (
                        "Review this string to determine "
                        "whether it contains a secret."
                    )
                })

    return findings


# ==========================================
# TEST ENTROPY ANALYZER
# ==========================================

if __name__ == "__main__":

    sample_text = """
    username = admin
    config_value = a8Fj92KlmP7xQ4wR9zT6
    normal_text = hello_world
    """

    results = analyze_entropy(
        sample_text,
        "entropy_test.py"
    )

    print("\n===== LEAKLENS ENTROPY REPORT =====")

    for finding in results:

        print("\nType:", finding["type"])
        print("File:", finding["file"])
        print("Line:", finding["line"])
        print("Entropy:", finding["entropy"])
        print("Detected:", finding["masked_value"])

    print("\nTotal suspicious strings:", len(results))
