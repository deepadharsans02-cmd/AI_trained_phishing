
from urllib.parse import urlparse
import ipaddress
import re


SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure",
    "account", "banking", "password",
    "signin", "confirm", "wallet"
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "shorturl.at", "is.gd", "cutt.ly",
    "rb.gy", "ow.ly"
]


def extract_features(url):

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    parsed = urlparse(
        url if "://" in url else "http://" + url
    )

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    hostname = hostname.lower()

    # IP address detection
    try:
        ipaddress.ip_address(hostname)
        ip_used = 1
    except ValueError:
        ip_used = 0

    # Suspicious keyword detection
    found_keywords = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in url.lower()
    ]

    # Subdomain count (heuristic)
    labels = hostname.split(".") if hostname else []
    subdomain_count = max(0, len(labels) - 2)

    # URL shortener detection
    shortener_used = int(
        hostname in URL_SHORTENERS
    )

    # Port detection
    try:
        port_used = int(parsed.port is not None)
    except ValueError:
        port_used = 0

    # 20 numerical features
    features = {

        "url_length": len(url),

        "hostname_length": len(hostname),

        "path_length": len(path),

        "query_length": len(query),

        "dot_count": hostname.count("."),

        "subdomain_count": subdomain_count,

        "https_available": int(
            parsed.scheme.lower() == "https"
        ),

        "ip_address_used": ip_used,

        "at_symbol_used": int("@" in url),

        "hyphen_in_hostname": int(
            "-" in hostname
        ),

        "digit_count": sum(
            char.isdigit() for char in url
        ),

        "special_char_count": sum(
            not char.isalnum() for char in url
        ),

        "double_slash_in_path": int(
            "//" in path
        ),

        "url_shortener_used": shortener_used,

        "suspicious_keyword_count": len(
            found_keywords
        ),

        "has_port": port_used,

        "has_fragment": int(
            bool(parsed.fragment)
        ),

        "percent_encoded_count": len(
            re.findall(r"%[0-9a-fA-F]{2}", url)
        ),

        "underscore_in_hostname": int(
            "_" in hostname
        ),

        "punycode_used": int(
            "xn--" in hostname
        )
    }

    return features, found_keywords


if __name__ == "__main__":

    test_url = "http://example.com/login"

    result, keywords = extract_features(test_url)

    print("\nURL FEATURE EXTRACTION")
    print("=" * 35)

    print("Input URL:", test_url)

    for name, value in result.items():
        print(f"{name}: {value}")

    print("\nMatched Keywords:", keywords)

    print("\nTotal Features:", len(result))
