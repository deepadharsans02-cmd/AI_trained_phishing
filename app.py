
from flask import (
    Flask, render_template, request,
    send_file, redirect, url_for,
    session, flash
)

from functools import wraps
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from urllib.parse import urlparse

from feature_extractor import extract_features
from risk_engine import calculate_risk
from message_detector import detect_message

from history_db import (
    initialize_db,
    save_scan,
    get_history,
    get_scan_by_id,
    create_user,
    get_user_by_username
)

from pdf_report import generate_report


app = Flask(__name__)

# Change this to a private random secret before final deployment
app.secret_key = "phishguard_local_secret_change_this"

initialize_db()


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

    return render_template(
        "register.html",
        error=error
    )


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

    return render_template(
        "login.html",
        error=error
    )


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

            # SAVE RESULT IN SESSION
            session["latest_scan_result"] = result

            # SAVE USER-WISE HISTORY
            scanned_item = (
                url if scan_type == "url" else message
            )

            save_scan(
                scan_type,
                scanned_item,
                result["score"],
                result["risk_level"],
                session["user_id"]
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
