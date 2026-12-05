
import os
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_report(
    scan_type,
    scanned_item,
    score,
    risk_level,
    keywords,
    reasons,
    ml_prediction=None,
    ml_confidence=None
):

    # Create reports folder
    os.makedirs("reports", exist_ok=True)

    # Generate unique PDF filename
    filename = "PhishGuard_Report_" + datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    ) + ".pdf"

    filepath = os.path.join("reports", filename)

    # Create PDF document
    document = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm
    )

    styles = getSampleStyleSheet()
    content = []

    # Report title
    content.append(
        Paragraph("PHISHGUARD SCAN REPORT", styles["Title"])
    )

    content.append(Spacer(1, 10 * mm))

    content.append(
        Paragraph(
            "Cybersecurity Risk Analysis",
            styles["Heading2"]
        )
    )

    content.append(Spacer(1, 5 * mm))

    # Scan information
    scan_date = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    data = [
        ["Scan Information", "Details"],
        ["Scan Type", escape(str(scan_type).upper())],
        ["Scanned Item", escape(str(scanned_item))],
        ["Threat Score", str(score) + "/100"],
        ["Risk Classification", escape(str(risk_level))],
        ["Scan Date", scan_date]
    ]

    table = Table(
        data,
        colWidths=[45 * mm, 115 * mm]
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke),
    ]))

    content.append(table)
    content.append(Spacer(1, 8 * mm))

    # AI Model Analysis
    content.append(
        Paragraph("AI Model Analysis", styles["Heading2"])
    )

    if ml_prediction is not None:

        ai_data = [
            ["AI Analysis", "Result"],
            ["AI Prediction", escape(str(ml_prediction))]
        ]

        if ml_confidence is not None:
            ai_data.append([
                "AI Confidence",
                str(ml_confidence) + "%"
            ])

        ai_table = Table(
            ai_data,
            colWidths=[45 * mm, 115 * mm]
        )

        ai_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke),
        ]))

        content.append(ai_table)

    else:
        content.append(
            Paragraph(
                "AI prediction information is not available.",
                styles["Normal"]
            )
        )

    content.append(Spacer(1, 8 * mm))

    # Detected keywords
    content.append(
        Paragraph("Detected Keywords", styles["Heading2"])
    )

    if keywords:
        for keyword in keywords:
            content.append(
                Paragraph(
                    "- " + escape(str(keyword)),
                    styles["Normal"]
                )
            )
    else:
        content.append(
            Paragraph(
                "No suspicious keywords detected.",
                styles["Normal"]
            )
        )

    content.append(Spacer(1, 5 * mm))

    # Detection reasons
    content.append(
        Paragraph("Detection Reasons", styles["Heading2"])
    )

    if reasons:
        for reason in reasons:
            content.append(
                Paragraph(
                    "- " + escape(str(reason)),
                    styles["Normal"]
                )
            )
    else:
        content.append(
            Paragraph(
                "No detection reasons available.",
                styles["Normal"]
            )
        )

    content.append(Spacer(1, 10 * mm))

    # Disclaimer
    content.append(
        Paragraph(
            "Note: This report combines rule-based analysis "
            "and machine learning predictions. AI confidence "
            "is a model estimate and does not guarantee "
            "detection accuracy. LOW RISK does not guarantee "
            "that a URL or message is safe.",
            styles["Italic"]
        )
    )

    # Generate PDF
    document.build(content)

    return filepath


if __name__ == "__main__":
    print("PhishGuard PDF Report Module Ready!")
