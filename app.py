from flask import (
    Flask, render_template, request,
    send_file, redirect, url_for, session
)

from functools import wraps

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename
from urllib.parse import urlparse

import os
import tempfile

from feature_extractor import extract_features
from risk_engine import calculate_risk
from message_detector import detect_message
from qr_scanner import scan_qr_code

# AI MODEL IMPORTS
from ml_training.predict_model import (
    predict_url,
    predict_message
)

# DATABASE IMPORTS
from history_db import (
    initialize_db,
    save_scan,
    get_history,
    get_scan_by_id,
    create_user,
    get_user_by_username,
    get_dashboard_stats,
    get_advanced_report_data
)

# PDF REPORT IMPORTS
from pdf_report import (
    generate_report,
    generate_advanced_report
)


app = Flask(__name__)

# APPLICATION CONFIGURATION

app.secret_key = "phishguard_local_secret_change_this"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

initialize_db()


# URL VALIDATION HELPER

def is_valid_url(value):

    parsed = urlparse(
        value if "://" in value else "http://" + value
    )

    return (
        bool(parsed.hostname)
        and "." in parsed.hostname
        and " " not in value
    )


# AI ANALYSIS HELPER

def get_ai_analysis(scan_type, scanned_item):

    if scan_type == "url":

        label, probabilities = predict_url(scanned_item)

        prediction = (
            "PHISHING" if label == 1
            else "LEGITIMATE"
        )

    elif scan_type == "message":

        label, probabilities = predict_message(scanned_item)

        prediction = (
            "SCAM" if label == 1
            else "NORMAL"
        )

    elif scan_type == "qr":

        if is_valid_url(scanned_item):

            label, probabilities = predict_url(scanned_item)

            prediction = (
                "PHISHING" if label == 1
                else "LEGITIMATE"
            )

        else:

            label, probabilities = predict_message(scanned_item)

            prediction = (
                "SCAM" if label == 1
                else "NORMAL"
            )

    else:

        return None, None

    confidence = round(
        probabilities[label] * 100, 2
    )

    return prediction, confidence


# LOGIN PROTECTION

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# REGISTRATION

@app.route("/register", methods=["GET", "POST"])
def register():

    error = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not username or not password or not confirm_password:

            error = "Please fill all fields."

        elif len(username) < 3:

            error = "Username must contain at least 3 characters."

        elif len(password) < 8:

            error = "Password must contain at least 8 characters."

        elif password != confirm_password:

            error = "Passwords do not match."

        else:

            password_hash = generate_password_hash(password)

            if create_user(username, password_hash):

                return redirect(url_for("login"))

            else:

                error = "Username already exists."

    return render_template("register.html", error=error)


# LOGIN

@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_user_by_username(username)

        if user and check_password_hash(user[2], password):

            session.clear()
            session["user_id"] = user[0]
            session["username"] = user[1]

            return redirect(url_for("home"))

        else:

            error = "Invalid username or password."

    return render_template("login.html", error=error)


# LOGOUT

@app.route("/logout")
@login_required
def logout():

    session.clear()

    return redirect(url_for("login"))


# HOME PAGE / SCANNER

@app.route("/", methods=["GET", "POST"])
@login_required
def home():

    result = None
    error = None
    scan_type = "url"

    if request.method == "POST":

        scan_type = request.form.get("scan_type", "url")

        try:

            # =================================
            # URL SCANNER WITH AI
            # =================================

            if scan_type == "url":

                url = request.form.get("url", "").strip()

                if not url:
                    raise ValueError("Please enter a URL.")

                if not is_valid_url(url):
                    raise ValueError("Please enter a valid URL.")

                features, keywords = extract_features(url)

                risk = calculate_risk(features)

                ml_label, ml_probabilities = predict_url(url)

                ml_prediction = (
                    "PHISHING" if ml_label == 1
                    else "LEGITIMATE"
                )

                ml_confidence = round(
                    ml_probabilities[ml_label] * 100, 2
                )

                result = {
                    "type": "url",
                    "url": url,
                    "features": features,
                    "keywords": keywords,
                    "score": risk["score"],
                    "risk_level": risk["risk_level"],
                    "reasons": risk["reasons"],
                    "ml_prediction": ml_prediction,
                    "ml_confidence": ml_confidence
                }


            # =================================
            # MESSAGE SCANNER WITH AI
            # =================================

            elif scan_type == "message":

                message = request.form.get(
                    "message", ""
                ).strip()

                if not message:
                    raise ValueError("Please enter a message.")

                detection = detect_message(message)

                ml_label, ml_probabilities = predict_message(message)

                ml_prediction = (
                    "SCAM" if ml_label == 1
                    else "NORMAL"
                )

                ml_confidence = round(
                    ml_probabilities[ml_label] * 100, 2
                )

                result = {
                    "type": "message",
                    "message": message,
                    "score": detection["risk_score"],
                    "risk_level": detection["risk_level"],
                    "keywords": detection["detected_keywords"],
                    "reasons": detection["reasons"],
                    "ml_prediction": ml_prediction,
                    "ml_confidence": ml_confidence
                }


            # =================================
            # QR SCANNER WITH AI
            # =================================

            elif scan_type == "qr":

                uploaded_file = request.files.get("qr_image")

                if not uploaded_file or not uploaded_file.filename:
                    raise ValueError("Please upload a QR code image.")

                safe_name = secure_filename(uploaded_file.filename)

                extension = os.path.splitext(safe_name)[1].lower()

                allowed_extensions = [
                    ".png", ".jpg", ".jpeg", ".webp"
                ]

                if extension not in allowed_extensions:
                    raise ValueError(
                        "Only PNG, JPG and WEBP images are allowed."
                    )

                temp_path = None

                try:

                    with tempfile.NamedTemporaryFile(
                        suffix=extension,
                        delete=False
                    ) as temp_file:

                        uploaded_file.save(temp_file)
                        temp_path = temp_file.name

                    qr_result = scan_qr_code(temp_path)

                finally:

                    if temp_path and os.path.exists(temp_path):
                        os.remove(temp_path)

                if not qr_result["success"]:
                    raise ValueError(qr_result["error"])

                qr_content = qr_result["data"]

                # QR CONTENT IS A URL

                if is_valid_url(qr_content):

                    features, keywords = extract_features(qr_content)

                    risk = calculate_risk(features)

                    score = risk["score"]
                    risk_level = risk["risk_level"]
                    reasons = risk["reasons"]

                    ml_label, ml_probabilities = predict_url(qr_content)

                    ml_prediction = (
                        "PHISHING" if ml_label == 1
                        else "LEGITIMATE"
                    )

                    ml_confidence = round(
                        ml_probabilities[ml_label] * 100, 2
                    )

                # QR CONTENT IS TEXT / MESSAGE

                else:

                    detection = detect_message(qr_content)

                    score = detection["risk_score"]
                    risk_level = detection["risk_level"]
                    keywords = detection["detected_keywords"]
                    reasons = detection["reasons"]

                    ml_label, ml_probabilities = predict_message(qr_content)

                    ml_prediction = (
                        "SCAM" if ml_label == 1
                        else "NORMAL"
                    )

                    ml_confidence = round(
                        ml_probabilities[ml_label] * 100, 2
                    )

                result = {
                    "type": "qr",
                    "qr_content": qr_content,
                    "score": score,
                    "risk_level": risk_level,
                    "keywords": keywords,
                    "reasons": reasons,
                    "ml_prediction": ml_prediction,
                    "ml_confidence": ml_confidence
                }

            else:

                raise ValueError("Invalid scan type.")


            # SAVE RESULT IN SESSION

            session["latest_scan_result"] = result


            # SAVE USER-WISE HISTORY

            if scan_type == "url":

                scanned_item = url

            elif scan_type == "message":

                scanned_item = message

            else:

                scanned_item = qr_content

            save_scan(
                scan_type,
                scanned_item,
                result["score"],
                result["risk_level"],
                session["user_id"],
                result.get("ml_prediction"),
                result.get("ml_confidence")
            )

        except ValueError as e:

            error = str(e)

    return render_template(
        "index.html",
        result=result,
        error=error,
        total_scans=len(get_history(session["user_id"])),
        scan_type=scan_type
    )


# ==========================================
# SECURITY ANALYTICS DASHBOARD
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    stats = get_dashboard_stats(session["user_id"])

    return render_template(
        "dashboard.html",
        stats=stats
    )


# ==========================================
# ADVANCED SECURITY REPORT
# ==========================================

@app.route("/advanced-security-report")
@login_required
def advanced_security_report():

    # GET CURRENT LOGGED-IN USER

    user_id = session["user_id"]

    username = session.get(
        "username",
        "PhishGuard User"
    )

    # GET USER-WISE SCAN RECORDS

    records = get_advanced_report_data(user_id)

    # GET DASHBOARD STATISTICS

    stats = get_dashboard_stats(user_id)

    # GENERATE ADVANCED PDF REPORT

    filepath = generate_advanced_report(
        username,
        records,
        stats
    )

    # DOWNLOAD PDF

    return send_file(
        filepath,
        as_attachment=True
    )


# SCAN HISTORY

@app.route("/history")
@login_required
def history():

    records = get_history(session["user_id"])

    return render_template(
        "history.html",
        records=records
    )


# MAIN SCAN PDF DOWNLOAD

@app.route("/download-report")
@login_required
def download_report():

    result = session.get("latest_scan_result")

    if not result:
        return "No scan result available.", 400

    scan_type = result["type"]

    if scan_type == "url":

        scanned_item = result["url"]

    elif scan_type == "message":

        scanned_item = result["message"]

    else:

        scanned_item = result["qr_content"]


    ml_prediction = result.get("ml_prediction")
    ml_confidence = result.get("ml_confidence")


    filepath = generate_report(
        scan_type,
        scanned_item,
        result["score"],
        result["risk_level"],
        result["keywords"],
        result["reasons"],
        ml_prediction,
        ml_confidence
    )

    return send_file(filepath, as_attachment=True)


# INDIVIDUAL HISTORY PDF DOWNLOAD

@app.route("/download-history-report/<int:scan_id>")
@login_required
def download_history_report(scan_id):

    record = get_scan_by_id(
        scan_id,
        session["user_id"]
    )

    if record is None:
        return "Scan record not found.", 404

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


    # RECONSTRUCT DETECTION DETAILS

    if scan_type == "url":

        features, keywords = extract_features(scanned_item)

        risk = calculate_risk(features)

        reasons = risk["reasons"]

    elif scan_type == "message":

        detection = detect_message(scanned_item)

        keywords = detection["detected_keywords"]

        reasons = detection["reasons"]

    elif scan_type == "qr":

        if is_valid_url(scanned_item):

            features, keywords = extract_features(scanned_item)

            risk = calculate_risk(features)

            reasons = risk["reasons"]

        else:

            detection = detect_message(scanned_item)

            keywords = detection["detected_keywords"]

            reasons = detection["reasons"]

    else:

        return "Invalid scan type.", 400


    # GET AI PREDICTION FOR HISTORY RECORD

    ml_prediction, ml_confidence = get_ai_analysis(
        scan_type,
        scanned_item
    )


    # GENERATE HISTORY PDF WITH AI DETAILS

    filepath = generate_report(
        scan_type,
        scanned_item,
        risk_score,
        risk_level,
        keywords,
        reasons,
        ml_prediction,
        ml_confidence
    )

    return send_file(filepath, as_attachment=True)


# APPLICATION START

if __name__ == "__main__":

    app.run(debug=True)
