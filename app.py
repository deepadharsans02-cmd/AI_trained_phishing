#app.py
from flask import Flask, render_template, request
from feature_extractor import extract_features
from risk_engine import calculate_risk
from urllib.parse import urlparse

app = Flask(__name__)

# Session-based scan counter
total_scans = 0


@app.route("/", methods=["GET", "POST"])
def home():

    global total_scans

    result = None
    error = None

    if request.method == "POST":

        url = request.form.get("url", "").strip()

        try:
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
                "url": url,
                "features": features,
                "keywords": keywords,
                "score": risk["score"],
                "risk_level": risk["risk_level"],
                "reasons": risk["reasons"]
            }

            total_scans += 1

        except ValueError as e:
            error = str(e)

    return render_template(
        "index.html",
        result=result,
        error=error,
        total_scans=total_scans
    )


if __name__ == "__main__":
    app.run(debug=True)
