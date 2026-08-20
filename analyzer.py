import re
import math
import ipaddress
from urllib.parse import urlparse, parse_qs


# -------------------------------------------------
# SUSPICIOUS KEYWORDS
# -------------------------------------------------

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "password",
    "passwd",
    "account",
    "update",
    "secure",
    "security",
    "bank",
    "banking",
    "wallet",
    "payment",
    "confirm",
    "credential",
    "authenticate",
    "recover",
    "unlock",
    "suspended",
    "bonus",
    "free",
    "gift",
    "urgent",
    "otp",
    "invoice"
]


# -------------------------------------------------
# SUSPICIOUS TOP-LEVEL DOMAINS
# -------------------------------------------------

SUSPICIOUS_TLDS = [
    ".xyz",
    ".top",
    ".click",
    ".loan",
    ".work",
    ".gq",
    ".tk",
    ".ml",
    ".cf",
    ".ga",
    ".buzz",
    ".live",
    ".rest"
]


# -------------------------------------------------
# URL SHORTENERS
# -------------------------------------------------

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "shorturl.at",
    "cutt.ly"
]


def calculate_entropy(text):
    """
    Calculate Shannon entropy.
    High entropy may indicate a random or obfuscated URL.
    """

    if not text:
        return 0

    entropy = 0
    length = len(text)

    for char in set(text):
        probability = text.count(char) / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 2)


def is_ip_address(domain):
    """
    Check whether the domain is an IP address.
    """

    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def get_risk_level(score):
    """
    Convert risk score into a threat level.
    """

    if score <= 25:
        return "SAFE", "🟢"
    elif score <= 50:
        return "SUSPICIOUS", "🟡"
    elif score <= 75:
        return "HIGH RISK", "🟠"
    else:
        return "PHISHING LIKELY", "🔴"


def analyze_url(url):
    """
    Main PhishGuard AI URL analysis function.
    Returns a complete cybersecurity threat report.
    """

    # Add protocol if user did not enter one
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)

    domain = parsed.netloc.lower()

    # Remove port if present
    domain_without_port = domain.split(":")[0]

    path = parsed.path.lower()
    query = parsed.query.lower()
    full_url = url.lower()

    risk_score = 0
    findings = []

    # -------------------------------------------------
    # 1. HTTPS CHECK
    # -------------------------------------------------

    if parsed.scheme != "https":
        risk_score += 15

        findings.append({
            "check": "HTTPS Security",
            "status": "WARNING",
            "points": 15,
            "message": "The URL does not use HTTPS encryption."
        })
    else:
        findings.append({
            "check": "HTTPS Security",
            "status": "SAFE",
            "points": 0,
            "message": "The URL uses HTTPS."
        })

    # -------------------------------------------------
    # 2. IP ADDRESS INSTEAD OF DOMAIN
    # -------------------------------------------------

    if is_ip_address(domain_without_port):
        risk_score += 25

        findings.append({
            "check": "IP-Based URL",
            "status": "DANGER",
            "points": 25,
            "message": "The URL uses an IP address instead of a normal domain name."
        })

    # -------------------------------------------------
    # 3. @ SYMBOL CHECK
    # -------------------------------------------------

    if "@" in url:
        risk_score += 20

        findings.append({
            "check": "@ Symbol Detection",
            "status": "DANGER",
            "points": 20,
            "message": "The URL contains '@', which can hide the real destination."
        })

    # -------------------------------------------------
    # 4. URL LENGTH CHECK
    # -------------------------------------------------

    if len(url) > 100:
        risk_score += 10

        findings.append({
            "check": "URL Length",
            "status": "WARNING",
            "points": 10,
            "message": f"Very long URL detected ({len(url)} characters)."
        })
    elif len(url) > 75:
        risk_score += 5

        findings.append({
            "check": "URL Length",
            "status": "WARNING",
            "points": 5,
            "message": f"Long URL detected ({len(url)} characters)."
        })

    # -------------------------------------------------
    # 5. TOO MANY SUBDOMAINS
    # -------------------------------------------------

    domain_parts = domain_without_port.split(".")

    if len(domain_parts) >= 5:
        risk_score += 15

        findings.append({
            "check": "Subdomain Analysis",
            "status": "WARNING",
            "points": 15,
            "message": "Too many subdomains detected, which may be used to impersonate a legitimate website."
        })
    elif len(domain_parts) >= 4:
        risk_score += 8

        findings.append({
            "check": "Subdomain Analysis",
            "status": "WARNING",
            "points": 8,
            "message": "Multiple subdomains detected."
        })

    # -------------------------------------------------
    # 6. SUSPICIOUS KEYWORD DETECTION
    # -------------------------------------------------

    detected_keywords = []

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in full_url:
            detected_keywords.append(keyword)

    if detected_keywords:
        keyword_points = min(len(detected_keywords) * 5, 20)
        risk_score += keyword_points

        findings.append({
            "check": "Phishing Keywords",
            "status": "WARNING",
            "points": keyword_points,
            "message": "Suspicious keywords found: " + ", ".join(detected_keywords)
        })

    # -------------------------------------------------
    # 7. SUSPICIOUS TLD CHECK
    # -------------------------------------------------

    detected_tld = None

    for tld in SUSPICIOUS_TLDS:
        if domain_without_port.endswith(tld):
            detected_tld = tld
            risk_score += 15

            findings.append({
                "check": "Domain TLD Analysis",
                "status": "WARNING",
                "points": 15,
                "message": f"Potentially suspicious top-level domain detected: {tld}"
            })

            break

    # -------------------------------------------------
    # 8. URL SHORTENER CHECK
    # -------------------------------------------------

    if domain_without_port in URL_SHORTENERS:
        risk_score += 15

        findings.append({
            "check": "URL Shortener Detection",
            "status": "WARNING",
            "points": 15,
            "message": "URL shortener detected. The final destination may be hidden."
        })

    # -------------------------------------------------
    # 9. EXCESSIVE HYPHENS
    # -------------------------------------------------

    hyphen_count = domain_without_port.count("-")

    if hyphen_count >= 3:
        risk_score += 10

        findings.append({
            "check": "Domain Pattern",
            "status": "WARNING",
            "points": 10,
            "message": f"Domain contains {hyphen_count} hyphens, which may indicate domain impersonation."
        })

    # -------------------------------------------------
    # 10. EXCESSIVE DIGITS
    # -------------------------------------------------

    digit_count = sum(char.isdigit() for char in domain_without_port)

    if digit_count >= 5:
        risk_score += 10

        findings.append({
            "check": "Numeric Pattern",
            "status": "WARNING",
            "points": 10,
            "message": "Domain contains an unusually high number of digits."
        })

    # -------------------------------------------------
    # 11. URL ENTROPY / OBFUSCATION CHECK
    # -------------------------------------------------

    entropy = calculate_entropy(url)

    if entropy > 5.0:
        risk_score += 10

        findings.append({
            "check": "URL Entropy Analysis",
            "status": "WARNING",
            "points": 10,
            "message": f"High URL entropy detected ({entropy}), which may indicate obfuscation."
        })

    # -------------------------------------------------
    # 12. MULTIPLE SPECIAL CHARACTERS
    # -------------------------------------------------

    special_characters = ["%", "&", "=", "_", "~"]

    special_count = sum(url.count(char) for char in special_characters)

    if special_count >= 8:
        risk_score += 10

        findings.append({
            "check": "Special Character Analysis",
            "status": "WARNING",
            "points": 10,
            "message": "Excessive special characters detected in the URL."
        })

    # -------------------------------------------------
    # 13. QUERY PARAMETER ANALYSIS
    # -------------------------------------------------

    try:
        parameters = parse_qs(parsed.query)

        if len(parameters) >= 8:
            risk_score += 5

            findings.append({
                "check": "Query Parameter Analysis",
                "status": "WARNING",
                "points": 5,
                "message": f"Large number of URL parameters detected ({len(parameters)})."
            })
    except Exception:
        pass

    # -------------------------------------------------
    # LIMIT SCORE TO 100
    # -------------------------------------------------

    risk_score = min(risk_score, 100)

    # Get final threat level
    risk_level, emoji = get_risk_level(risk_score)

    # -------------------------------------------------
    # GENERATE SUMMARY
    # -------------------------------------------------

    if risk_level == "SAFE":
        summary = (
            "No major phishing indicators were detected. "
            "However, this automated analysis cannot guarantee that a website is completely safe."
        )

    elif risk_level == "SUSPICIOUS":
        summary = (
            "Some suspicious indicators were detected. "
            "Users should verify the website and avoid entering sensitive information."
        )

    elif risk_level == "HIGH RISK":
        summary = (
            "Multiple phishing indicators were detected. "
            "Avoid entering passwords, banking information, OTPs, or personal data."
        )

    else:
        summary = (
            "Strong phishing indicators were detected. "
            "Do not enter credentials or sensitive information. The URL should be treated as potentially malicious."
        )

    # -------------------------------------------------
    # RETURN COMPLETE REPORT
    # -------------------------------------------------

    return {
        "url": url,
        "domain": domain_without_port,
        "protocol": parsed.scheme.upper(),
        "url_length": len(url),
        "entropy": entropy,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_emoji": emoji,
        "findings": findings,
        "summary": summary,
        "detected_keywords": detected_keywords,
        "analysis_status": "COMPLETED"
    }


# -------------------------------------------------
# TEST MODE
# -------------------------------------------------

if __name__ == "__main__":

    test_url = input("Enter URL to analyze: ")

    report = analyze_url(test_url)

    print("\n" + "=" * 50)
    print("PHISHGUARD AI - THREAT ANALYSIS REPORT")
    print("=" * 50)

    print(f"\nURL: {report['url']}")
    print(f"Domain: {report['domain']}")
    print(f"Protocol: {report['protocol']}")
    print(f"Risk Score: {report['risk_score']}/100")
    print(f"Threat Level: {report['risk_emoji']} {report['risk_level']}")
    print(f"URL Entropy: {report['entropy']}")

    print("\n--- SECURITY FINDINGS ---")

    if report["findings"]:
        for finding in report["findings"]:
            print(
                f"\n[{finding['status']}] "
                f"{finding['check']} "
                f"(+{finding['points']} points)"
            )
            print(f"  -> {finding['message']}")
    else:
        print("\nNo suspicious indicators detected.")

    print("\n--- FINAL SUMMARY ---")
    print(report["summary"])
    print("\n" + "=" * 50)