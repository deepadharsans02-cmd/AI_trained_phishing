
from flask import Flask, render_template, request, send_file
from feature_extractor import extract_features
from risk_engine import calculate_risk
from message_detector import detect_message
from urllib.parse import urlparse

from history_db import (
    initialize_db,
    save_scan,
    get_history,
    get_scan_by_id
)

from pdf_report import generate_report


app = Flask(__name__)

initialize_db()

total_scans = 0
latest_scan_result = None


# HOME PAGE
@app.route("/", methods=["GET", "POST"])
def home():

    global total_scans, latest_scan_result

    result = None
    error = None
    scan_type = "url"

    if request.method == "POST":

        scan_type = request.form.get("scan_type", "url")

        try:

            # URL SCANNER
            if scan_type == "url":

                url = request.form.get("url", "").strip()

                if not url:
                    raise ValueError("Please enter a URL.")

                parsed = urlparse(
                    url if "://" in url else "http://" + url
                )

                if (
                    not parsed.hostname
                    or "." not in parsed.hostname
                    or " " in url
                ):
                    raise ValueError("Please enter a valid URL.")

                features, keywords = extract_features(url)

                risk = calculate_risk(features)

                result = {
                    "type": "url",
                    "url": url,
                    "features": features,
                    "keywords": keywords,
                    "score": risk["score"],
                    "risk_level": risk["risk_level"],
                    "reasons": risk["reasons"]
                }

            # MESSAGE SCANNER
            elif scan_type == "message":

                message = request.form.get(
                    "message", ""
                ).strip()

                if not message:
                    raise ValueError("Please enter a message.")

                detection = detect_message(message)

                result = {
                    "type": "message",
                    "message": message,
                    "score": detection["risk_score"],
                    "risk_level": detection["risk_level"],
                    "keywords": detection["detected_keywords"],
                    "reasons": detection["reasons"]
                }

            else:

                raise ValueError("Invalid scan type.")

            # SAVE LATEST RESULT
            latest_scan_result = result

            total_scans += 1

            scanned_item = (
                url if scan_type == "url" else message
            )

            save_scan(
                scan_type,
                scanned_item,
                result["score"],
                result["risk_level"]
            )

        except ValueError as e:

            error = str(e)

    return render_template(
        "index.html",
        result=result,
        error=error,
        total_scans=total_scans,
        scan_type=scan_type
    )


# SCAN HISTORY PAGE
@app.route("/history")
def history():

    records = get_history()

    return render_template(
        "history.html",
        records=records
    )


# MAIN SCAN PDF DOWNLOAD
@app.route("/download-report")
def download_report():

    if not latest_scan_result:
        return "No scan result available.", 400

    result = latest_scan_result

    scan_type = result["type"]

    scanned_item = (
        result["url"]
        if scan_type == "url"
        else result["message"]
    )

    filepath = generate_report(
        scan_type,
        scanned_item,
        result["score"],
        result["risk_level"],
        result["keywords"],
        result["reasons"]
    )

    return send_file(
        filepath,
        as_attachment=True
    )


# INDIVIDUAL HISTORY PDF DOWNLOAD
@app.route("/download-history-report/<int:scan_id>")
def download_history_report(scan_id):

    record = get_scan_by_id(scan_id)

    if record is None:
        return "Scan record not found.", 404

    (
        record_id,
        scan_type,
        scanned_item,
        risk_score,
        risk_level,
        scan_date
    ) = record

    # RECONSTRUCT DETECTION DETAILS
    if scan_type == "url":

        features, keywords = extract_features(scanned_item)

        risk = calculate_risk(features)

        reasons = risk["reasons"]

    elif scan_type == "message":

        detection = detect_message(scanned_item)

        keywords = detection["detected_keywords"]

        reasons = detection["reasons"]

    else:

        return "Invalid scan type.", 400

    # GENERATE INDIVIDUAL PDF
    filepath = generate_report(
        scan_type,
        scanned_item,
        risk_score,
        risk_level,
        keywords,
        reasons
    )

    return send_file(
        filepath,
        as_attachment=True
    )


if __name__ == "__main__":

    app.run(debug=True)
