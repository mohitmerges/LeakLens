
# ==========================================
# LEAKLENS - RISK ANALYSIS ENGINE
# ==========================================

SEVERITY_SCORES = {
    "Critical": 40,
    "High": 25,
    "Medium": 10,
    "Low": 5
}


def calculate_finding_risk(finding):
    """Calculate the risk score of an individual finding."""

    severity = finding.get("severity", "Low")

    score = SEVERITY_SCORES.get(severity, 5)

    return score


def classify_risk(score):
    """Classify overall security risk."""

    if score >= 80:
        return "Critical"

    elif score >= 50:
        return "High"

    elif score >= 20:
        return "Medium"

    else:
        return "Low"


def analyze_risks(findings):
    """Analyze all findings and generate a security summary."""

    total_findings = len(findings)

    severity_count = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    total_score = 0

    for finding in findings:

        severity = finding.get("severity", "Low")

        if severity not in severity_count:
            severity = "Low"

        severity_count[severity] += 1

        risk_score = calculate_finding_risk(finding)

        finding["risk_score"] = risk_score

        total_score += risk_score

    # Keep the overall score between 0 and 100.
    overall_score = min(total_score, 100)

    overall_risk = classify_risk(overall_score)

    return {
        "total_findings": total_findings,
        "severity_count": severity_count,
        "total_score": total_score,
        "security_score": overall_score,
        "overall_risk": overall_risk
    }


# ==========================================
# TEST RISK ANALYSIS ENGINE
# ==========================================

if __name__ == "__main__":

    sample_findings = [

        {"type": "API Key", "severity": "Critical"},

        {"type": "Password", "severity": "High"},

        {"type": "Secret Token", "severity": "Critical"},

        {"type": "Suspicious String", "severity": "Medium"},

        {"type": "Email Address", "severity": "Low"}
    ]

    report = analyze_risks(sample_findings)

    print("\n========== LEAKLENS RISK REPORT ==========")

    print("Total Findings:", report["total_findings"])

    print("\nSeverity Analysis:")

    for severity, count in report["severity_count"].items():

        print(f"{severity}: {count}")

    print("\nTotal Risk Points:", report["total_score"])

    print("Security Risk Score:", report["security_score"], "/ 100")

    print("Overall Risk Level:", report["overall_risk"])

    print("\n==========================================")
