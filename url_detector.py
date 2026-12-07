
import re
from urllib.parse import urlparse

def analyse_url(url):

    score = 0
    findings = []

    # 1. Parse URL
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # 2. Check for IP address
    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    if re.match(ip_pattern, hostname):
        score += 25
        findings.append("Uses an IP address instead of a domain")

    # 3. Check HTTPS
    if parsed.scheme != "https":
        score += 10
        findings.append("Does not use HTTPS")

    # 4. Check @ symbol
    if "@" in url:
        score += 20
        findings.append("Contains an @ symbol")

    # 5. Check URL length
    if len(url) > 75:
        score += 10
        findings.append("Unusually long URL")

    # 6. Check suspicious keywords
    keywords = [
        "login", "verify", "account",
        "update", "secure", "banking",
        "password", "confirm"
    ]

    for keyword in keywords:
        if keyword in url.lower():
            score += 5
            findings.append(
                f"Contains suspicious keyword: {keyword}"
            )

    # 7. Check number of subdomains
    if len(hostname.split(".")) > 3:
        score += 15
        findings.append("Contains multiple subdomains")

    # 8. Limit score
    score = min(score, 100)

    # 9. Determine risk level
    if score >= 50:
        risk = "HIGH RISK"
    elif score >= 25:
        risk = "MEDIUM RISK"
    else:
        risk = "LOW RISK"

    # 10. Display results
    print("\n------ URL SECURITY REPORT ------")
    print("URL:", url)
    print("Risk Score:", score, "/ 100")
    print("Risk Level:", risk)

    print("\nSecurity Findings:")

    if findings:
        for finding in findings:
            print("-", finding)
    else:
        print("No suspicious indicators detected.")

    print("---------------------------------")


# Main program
print("SUSPICIOUS URL DETECTOR")
print("-----------------------")

user_url = input("Enter a URL to analyse: ")

analyse_url(user_url)
