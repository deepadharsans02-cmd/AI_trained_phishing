
import re

# Suspicious keywords and their risk weights
SUSPICIOUS_KEYWORDS = {
    "urgent": 10,
    "immediately": 10,
    "click here": 15,
    "verify your account": 20,
    "account blocked": 20,
    "won": 10,
    "prize": 15,
    "lottery": 20,
    "claim": 10,
    "free gift": 15,
    "bank details": 20,
    "otp": 15,
    "password": 15,
    "upi": 10,
    "send money": 20,
    "transfer money": 20,
    "suspended": 15,
    "limited time": 10,
    "kyc": 10
}


def detect_message(message):

    message = message.lower()

    score = 0
    detected_keywords = []
    reasons = []

    # Keyword analysis
    for keyword, weight in SUSPICIOUS_KEYWORDS.items():

        if keyword in message:
            score += weight
            detected_keywords.append(keyword)
            reasons.append(f"Suspicious keyword detected: {keyword}")

    # URL presence check
    urls = re.findall(r'https?://\S+|www\.\S+', message)

    if urls:
        score += 15
        reasons.append("Message contains a link")

    # Final risk score
    score = min(score, 100)

    if score >= 60:
        risk_level = "HIGH RISK"
    elif score >= 30:
        risk_level = "MEDIUM RISK"
    else:
        risk_level = "LOW RISK"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "detected_keywords": detected_keywords,
        "reasons": reasons
    }


# Testing
if __name__ == "__main__":

    sample = "Congratulations! You won a prize. Click here immediately!"

    result = detect_message(sample)

    print("MESSAGE SCAM DETECTION")
    print("---------------------")
    print("Risk Score:", result["risk_score"])
    print("Risk Level:", result["risk_level"])
    print("Detected Keywords:", result["detected_keywords"])
    print("Reasons:", result["reasons"])
