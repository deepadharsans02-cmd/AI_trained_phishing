
import os
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)

from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart


# ==========================================
# COMMON PDF SETTINGS
# ==========================================

def create_styles():

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        fontSize=11,
        textColor=colors.HexColor("#52627A"),
        spaceAfter=12
    ))

    styles.add(ParagraphStyle(
        name="SmallText",
        parent=styles["Normal"],
        fontSize=7,
        leading=9,
        wordWrap="CJK"
    ))

    styles.add(ParagraphStyle(
        name="TableText",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        wordWrap="CJK"
    ))

    return styles


def create_report_filename(prefix):

    os.makedirs("reports", exist_ok=True)

    filename = (
        prefix + "_"
        + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        + ".pdf"
    )

    return os.path.join("reports", filename)


def add_footer(canvas, document):

    canvas.saveState()

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)

    canvas.drawString(
        20 * mm,
        12 * mm,
        "PHISHGUARD | OFFLINE SECURITY SYSTEM"
    )

    canvas.drawRightString(
        A4[0] - 20 * mm,
        12 * mm,
        "Page " + str(document.page)
    )

    canvas.restoreState()


def create_table(data, widths):

    table = Table(
        data,
        colWidths=widths,
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142B50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#C7D0DC")),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#F1F5F9")
        ])
    ]))

    return table


# ==========================================
# INDIVIDUAL SCAN PDF REPORT
# EXISTING FUNCTION PRESERVED
# ==========================================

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

    filepath = create_report_filename("PhishGuard_Report")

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

    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    data = [
        ["Scan Information", "Details"],
        ["Scan Type", escape(str(scan_type).upper())],
        ["Scanned Item", escape(str(scanned_item))],
        ["Threat Score", str(score) + "/100"],
        ["Risk Classification", escape(str(risk_level))],
        ["Scan Date", scan_date]
    ]

    content.append(
        create_table(data, [45 * mm, 115 * mm])
    )

    content.append(Spacer(1, 8 * mm))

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

        content.append(
            create_table(ai_data, [45 * mm, 115 * mm])
        )

    else:

        content.append(
            Paragraph(
                "AI prediction information is not available.",
                styles["Normal"]
            )
        )

    content.append(Spacer(1, 8 * mm))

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

    document.build(
        content,
        onFirstPage=add_footer,
        onLaterPages=add_footer
    )

    return filepath


# ==========================================
# ADVANCED REPORT CHARTS
# ==========================================

def create_pie_chart(phishing, safe):

    drawing = Drawing(240, 155)

    chart = Pie()
    chart.x = 65
    chart.y = 20
    chart.width = 110
    chart.height = 110

    chart.data = [phishing, safe]

    chart.labels = [
        "Phishing",
        "Safe"
    ]

    chart.slices.strokeWidth = 1
    chart.slices[0].fillColor = colors.HexColor("#DC3545")
    chart.slices[1].fillColor = colors.HexColor("#198754")

    drawing.add(chart)

    return drawing


def create_bar_chart(url, message, qr):

    drawing = Drawing(400, 190)

    chart = VerticalBarChart()

    chart.x = 45
    chart.y = 35
    chart.width = 320
    chart.height = 125

    chart.data = [[url, message, qr]]

    chart.categoryAxis.categoryNames = [
        "URL",
        "Message",
        "QR"
    ]

    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(
        5,
        url,
        message,
        qr
    )

    chart.valueAxis.valueStep = max(
        1,
        chart.valueAxis.valueMax // 5
    )

    chart.bars[0].fillColor = colors.HexColor("#2878C8")

    chart.categoryAxis.labels.fontSize = 9
    chart.valueAxis.labels.fontSize = 8

    drawing.add(chart)

    return drawing


# ==========================================
# ADVANCED SECURITY REPORT
# ==========================================

def generate_advanced_report(
    username,
    records,
    stats
):

    filepath = create_report_filename(
        "PhishGuard_Advanced_Security_Report"
    )

    document = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm
    )

    styles = create_styles()
    content = []

    total = len(records)

    phishing = stats["phishing_detected"]
    safe = stats["safe_detected"]

    url = stats["url_scans"]
    message = stats["message_scans"]
    qr = stats["qr_scans"]

    classified = phishing + safe

    average_score = (
        sum(record[3] for record in records) / total
        if total else 0
    )

    generated_date = datetime.now().strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    # ======================================
    # COVER / EXECUTIVE SUMMARY
    # ======================================

    content.append(
        Paragraph(
            "PHISHGUARD",
            styles["Title"]
        )
    )

    content.append(
        Paragraph(
            "ADVANCED SECURITY ANALYSIS REPORT",
            styles["Heading2"]
        )
    )

    content.append(
        Paragraph(
            "Offline Cybersecurity Monitoring and Analysis",
            styles["ReportSubtitle"]
        )
    )

    content.append(Spacer(1, 5 * mm))

    summary_data = [
        ["REPORT INFORMATION", "DETAILS"],
        ["Generated For", escape(str(username))],
        ["Generated Date", generated_date],
        ["Total Recorded Scans", str(total)],
        ["AI Classified Scans", str(classified)],
        ["Average Threat Score", str(round(average_score, 2)) + "/100"]
    ]

    content.append(
        create_table(summary_data, [65 * mm, 105 * mm])
    )

    content.append(Spacer(1, 8 * mm))

    content.append(
        Paragraph(
            "Executive Summary",
            styles["Heading2"]
        )
    )

    content.append(
        Paragraph(
            "This report summarizes the scan records stored "
            "in the local PhishGuard database for the selected "
            "user. It includes URL, message and QR scan activity, "
            "AI predictions and recorded risk classifications.",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 6 * mm))

    # ======================================
    # SCAN STATISTICS
    # ======================================

    content.append(
        Paragraph(
            "Scan Activity Overview",
            styles["Heading2"]
        )
    )

    scan_data = [
        ["Scan Category", "Total Scans"],
        ["URL Scans", str(url)],
        ["Message Scans", str(message)],
        ["QR Scans", str(qr)],
        ["All Scans", str(total)]
    ]

    content.append(
        create_table(scan_data, [85 * mm, 85 * mm])
    )

    content.append(Spacer(1, 7 * mm))

    content.append(
        Paragraph(
            "AI Detection Summary",
            styles["Heading2"]
        )
    )

    ai_data = [
        ["Detection Category", "Count"],
        ["Phishing / Scam", str(phishing)],
        ["Legitimate / Normal", str(safe)],
        ["AI Classified Total", str(classified)],
        ["Not Classified", str(max(0, total - classified))]
    ]

    content.append(
        create_table(ai_data, [85 * mm, 85 * mm])
    )

    # ======================================
    # VISUAL ANALYTICS
    # ======================================

    content.append(Spacer(1, 8 * mm))

    content.append(
        Paragraph(
            "Visual Security Analytics",
            styles["Heading2"]
        )
    )

    if classified > 0:

        content.append(
            Paragraph(
                "AI prediction distribution",
                styles["Normal"]
            )
        )

        content.append(
            create_pie_chart(phishing, safe)
        )

    else:

        content.append(
            Paragraph(
                "No AI classification data is available "
                "for the pie chart.",
                styles["Normal"]
            )
        )

    content.append(Spacer(1, 5 * mm))

    content.append(
        Paragraph(
            "Scan type distribution",
            styles["Normal"]
        )
    )

    if total > 0:
        content.append(
            create_bar_chart(url, message, qr)
        )
    else:
        content.append(
            Paragraph(
                "No scan activity is available.",
                styles["Normal"]
            )
        )

    # ======================================
    # RISK DISTRIBUTION
    # ======================================

    content.append(PageBreak())

    content.append(
        Paragraph(
            "Risk Classification Analysis",
            styles["Heading1"]
        )
    )

    risk_counts = {}

    for record in records:

        risk = str(record[4]).upper()

        risk_counts[risk] = risk_counts.get(risk, 0) + 1

    risk_data = [
        ["Risk Classification", "Number of Scans"]
    ]

    for risk, count in sorted(risk_counts.items()):
        risk_data.append([escape(risk), str(count)])

    if not risk_counts:
        risk_data.append(["No Records", "0"])

    content.append(
        create_table(risk_data, [85 * mm, 85 * mm])
    )

    content.append(Spacer(1, 8 * mm))

    # ======================================
    # DETAILED SCAN RECORDS
    # ======================================

    content.append(
        Paragraph(
            "Detailed Scan History",
            styles["Heading1"]
        )
    )

    content.append(
        Paragraph(
            "The following table contains the scan records "
            "associated with this user account.",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 5 * mm))

    detail_data = [[
        "ID",
        "Type",
        "Scanned Item",
        "Score",
        "Risk",
        "AI Result",
        "Confidence"
    ]]

    for record in records:

        (
            record_id,
            scan_type,
            scanned_item,
            risk_score,
            risk_level,
            scan_date,
            ml_prediction,
            ml_confidence
        ) = record

        item_text = str(scanned_item)

        if len(item_text) > 100:
            item_text = item_text[:100] + "..."

        detail_data.append([
            str(record_id),
            escape(str(scan_type).upper()),
            Paragraph(
                escape(item_text),
                styles["SmallText"]
            ),
            str(risk_score),
            escape(str(risk_level)),
            escape(str(ml_prediction or "N/A")),
            (
                str(ml_confidence) + "%"
                if ml_confidence is not None
                else "N/A"
            )
        ])

    if not records:

        detail_data.append([
            "-",
            "-",
            "No scan records available.",
            "-",
            "-",
            "-",
            "-"
        ])

    detail_table = Table(
        detail_data,
        colWidths=[
            10 * mm,
            17 * mm,
            57 * mm,
            15 * mm,
            22 * mm,
            27 * mm,
            22 * mm
        ],
        repeatRows=1
    )

    detail_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142B50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            colors.HexColor("#F1F5F9")
        ])
    ]))

    content.append(detail_table)

    # ======================================
    # SECURITY RECOMMENDATIONS
    # ======================================

    content.append(PageBreak())

    content.append(
        Paragraph(
            "Security Recommendations",
            styles["Heading1"]
        )
    )

    recommendations = [
        "Verify website addresses carefully before entering "
        "passwords or personal information.",

        "Avoid clicking suspicious links received through "
        "SMS, email or messaging applications.",

        "Do not share OTPs, passwords or banking credentials "
        "with unknown contacts.",

        "Verify QR code destinations before opening "
        "the linked website.",

        "Treat high-risk and suspicious scan results "
        "with caution.",

        "Keep software and security tools updated "
        "when updates are available."
    ]

    for recommendation in recommendations:

        content.append(
            Paragraph(
                "- " + recommendation,
                styles["Normal"]
            )
        )

        content.append(Spacer(1, 3 * mm))

    content.append(Spacer(1, 8 * mm))

    content.append(
        Paragraph(
            "Report Limitations",
            styles["Heading2"]
        )
    )

    content.append(
        Paragraph(
            "This report is generated from locally stored "
            "PhishGuard scan history. AI confidence represents "
            "the model's prediction estimate and does not "
            "guarantee detection accuracy. A LOW RISK result "
            "does not guarantee that a URL, message or QR "
            "destination is safe. This report is intended "
            "for security awareness and preliminary analysis.",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 12 * mm))

    content.append(
        Paragraph(
            "END OF PHISHGUARD SECURITY REPORT",
            styles["ReportSubtitle"]
        )
    )

    # ======================================
    # GENERATE PDF
    # ======================================

    document.build(
        content,
        onFirstPage=add_footer,
        onLaterPages=add_footer
    )

    return filepath


# ==========================================
# MODULE TEST
# ==========================================

if __name__ == "__main__":

    print("PhishGuard PDF Report Module Ready!")
    print("Individual Report Generator: READY")
    print("Advanced Security Report Generator: READY")
