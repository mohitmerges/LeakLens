
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_pdf_report(scan_data):
    """Generate a downloadable LeakLens PDF report."""

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=35,
        bottomMargin=35
    )

    styles = getSampleStyleSheet()
    elements = []

    findings = scan_data.get("findings", [])
    report = scan_data.get("report", {})

    def safe_text(value):
        return escape(str(value if value is not None else ""))

    # Severity colours
    severity_colors = {
        "Critical": "#DC2626",
        "High": "#EA580C",
        "Medium": "#A16207",
        "Low": "#15803D"
    }

    # Report heading
    elements.append(
        Paragraph("LeakLens", styles["Title"])
    )

    elements.append(
        Paragraph(
            "Security Assessment Report",
            styles["Heading2"]
        )
    )

    elements.append(
        Paragraph(
            "Generated: " +
            datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 10))

    # Calculate severity counts
    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for finding in findings:

        severity = str(
            finding.get("severity", "")
        ).strip().title()

        if severity in severity_counts:
            severity_counts[severity] += 1

    # Security summary
    elements.append(
        Paragraph("Scan Summary", styles["Heading2"])
    )

    summary = [
        ["Parameter", "Result"],

        ["Total Findings", str(len(findings))],

        [
            "Files Scanned",
            str(scan_data.get("scanned_files", 0))
        ],

        [
            "Git Findings",
            str(scan_data.get("git_findings", 0))
        ],

        [
            "Risk Score",
            f"{report['security_score']}/100"
            if "security_score" in report else "N/A"
        ],

        [
            "Risk Level",
            f"{report['overall_risk']} Risk"
            if "overall_risk" in report else "N/A"
        ],

        ["Critical", str(severity_counts["Critical"])],
        ["High", str(severity_counts["High"])],
        ["Medium", str(severity_counts["Medium"])],
        ["Low", str(severity_counts["Low"])]
    ]

    summary_table = Table(
        summary,
        colWidths=[250, 200],
        repeatRows=1
    )

    # Basic summary table styling
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#172B4D")),

        ("TEXTCOLOR", (0, 0), (-1, 0),
         colors.white),

        ("FONTNAME", (0, 0), (-1, 0),
         "Helvetica-Bold"),

        ("GRID", (0, 0), (-1, -1),
         0.5, colors.lightgrey),

        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),

        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#F1F5F9")])
    ]))

    # ==========================================
    # COLOUR-CODED SUMMARY TABLE
    # ==========================================

    risk_level = str(
        report.get("overall_risk", "")
    ).strip().title()

    risk_color = severity_colors.get(
        risk_level, "#000000"
    )

    summary_table.setStyle(TableStyle([

        # Risk score and risk level
        ("TEXTCOLOR", (1, 4), (1, 5),
         colors.HexColor(risk_color)),

        ("FONTNAME", (1, 4), (1, 5),
         "Helvetica-Bold"),

        # Critical severity
        ("TEXTCOLOR", (0, 6), (1, 6),
         colors.HexColor(severity_colors["Critical"])),

        # High severity
        ("TEXTCOLOR", (0, 7), (1, 7),
         colors.HexColor(severity_colors["High"])),

        # Medium severity
        ("TEXTCOLOR", (0, 8), (1, 8),
         colors.HexColor(severity_colors["Medium"])),

        # Low severity
        ("TEXTCOLOR", (0, 9), (1, 9),
         colors.HexColor(severity_colors["Low"])),

        # Bold severity rows
        ("FONTNAME", (0, 6), (1, 9),
         "Helvetica-Bold")
    ]))

    elements.append(summary_table)
    elements.append(Spacer(1, 10))

    # ==========================================
    # DETAILED SECURITY FINDINGS
    # ==========================================

    elements.append(
        Paragraph(
            "Detected Security Findings",
            styles["Heading2"]
        )
    )

    if not findings:

        elements.append(
            Paragraph(
                "No security findings were reported.",
                styles["Normal"]
            )
        )

    else:

        for number, finding in enumerate(findings, 1):

            finding_type = safe_text(
                finding.get("type", "Unknown")
            )

            severity = str(
                finding.get("severity", "Unknown")
            ).strip().title()

            severity_color = severity_colors.get(
                severity, "#000000"
            )

            file_name = safe_text(
                str(finding.get("file", "Unknown"))
                .replace("\\", "/")
                .split("/")[-1]
            )

            masked_value = safe_text(
                finding.get("masked_value", "Hidden")
            )

            recommendation = safe_text(
                finding.get(
                    "recommendation",
                    "Review and remove sensitive information."
                )
            )

            # Finding title
            elements.append(
                Paragraph(
                    f"{number}. {finding_type}",
                    styles["Heading3"]
                )
            )

            # Colour-coded severity
            elements.append(
                Paragraph(
                    f'<b>Severity:</b> '
                    f'<font color="{severity_color}">'
                    f'<b>{safe_text(severity)}</b></font>',
                    styles["Normal"]
                )
            )

            # File name
            elements.append(
                Paragraph(
                    f"<b>File:</b> {file_name}",
                    styles["Normal"]
                )
            )

            # Masked sensitive value
            elements.append(
                Paragraph(
                    f"<b>Detected Value:</b> {masked_value}",
                    styles["Normal"]
                )
            )

            # Security recommendation
            elements.append(
                Paragraph(
                    f"<b>Recommendation:</b> {recommendation}",
                    styles["Normal"]
                )
            )

            elements.append(Spacer(1, 6))

    # ==========================================
    # REPORT FOOTER
    # ==========================================

    elements.append(Spacer(1, 8))

    elements.append(
        Paragraph(
            "This report contains automated security "
            "findings. Manual verification is recommended.",
            styles["Italic"]
        )
    )

    elements.append(
        Paragraph(
            "Generated by LeakLens",
            styles["Heading3"]
        )
    )

    # Build PDF document
    document.build(elements)

    buffer.seek(0)

    return buffer
