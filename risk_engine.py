
def calculate_risk(features):

    score = 0
    reasons = []

    # 1. IP address in URL
    if features["ip_address_used"]:
        score += 25
        reasons.append("IP address used instead of domain")

    # 2. @ symbol
    if features["at_symbol_used"]:
        score += 15
        reasons.append("URL contains @ symbol")

    # 3. URL shortener
    if features["url_shortener_used"]:
        score += 10
        reasons.append("URL uses a known shortening service")

    # 4. Punycode
    if features["punycode_used"]:
        score += 15
        reasons.append("Punycode domain detected")

    # 5. Multiple subdomains
    if features["subdomain_count"] >= 3:
        score += 10
        reasons.append("Unusually high number of subdomains")

    # 6. Long URL
    if features["url_length"] > 100:
        score += 10
        reasons.append("Unusually long URL")
    elif features["url_length"] > 75:
        score += 5
        reasons.append("Long URL detected")

    # 7. Suspicious keywords
    keyword_count = features["suspicious_keyword_count"]

    if keyword_count > 0:
        points = min(keyword_count * 4, 12)
        score += points
        reasons.append(
            f"{keyword_count} suspicious keyword(s) detected"
        )

    # 8. HTTP instead of HTTPS
    if not features["https_available"]:
        score += 5
        reasons.append("HTTPS is not used")

    # 9. Custom port
    if features["has_port"]:
        score += 5
        reasons.append("Custom port number detected")

    # 10. Hyphen in hostname
    if features["hyphen_in_hostname"]:
        score += 5
        reasons.append("Hyphen present in hostname")

    # 11. Encoded characters
    if features["percent_encoded_count"] > 0:
        score += 5
        reasons.append("Percent-encoded characters detected")

    # 12. Double slash in path
    if features["double_slash_in_path"]:
        score += 5
        reasons.append("Double slash found in URL path")

    # 13. Underscore in hostname
    if features["underscore_in_hostname"]:
        score += 10
        reasons.append("Underscore found in hostname")

    # Final score
    score = min(score, 100)

    # Risk classification
    if score >= 60:
        risk_level = "HIGH RISK"

    elif score >= 30:
        risk_level = "MEDIUM RISK"

    else:
        risk_level = "LOW RISK"

    if not reasons:
        reasons.append("No configured suspicious URL indicators detected")

    return {
        "score": score,
        "risk_level": risk_level,
        "reasons": reasons
    }


if __name__ == "__main__":

    sample_features = {
        "ip_address_used": 0,
        "at_symbol_used": 0,
        "url_shortener_used": 0,
        "punycode_used": 0,
        "subdomain_count": 0,
        "url_length": 24,
        "suspicious_keyword_count": 1,
        "https_available": 0,
        "has_port": 0,
        "hyphen_in_hostname": 0,
        "percent_encoded_count": 0,
        "double_slash_in_path": 0,
        "underscore_in_hostname": 0
    }

    result = calculate_risk(sample_features)

    print("\nPHISHGUARD RISK ANALYSIS")
    print("-----------------------")
    print("Risk Score:", result["score"], "/ 100")
    print("Risk Level:", result["risk_level"])

    print("\nDetection Reasons:")

    for reason in result["reasons"]:
        print("-", reason)
