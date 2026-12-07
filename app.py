
import streamlit as st
import requests
import os
import re
import ipaddress

from dotenv import load_dotenv
from urllib.parse import urlparse

# -----------------------------
# CONFIGURATION
# -----------------------------

load_dotenv()

API_KEY = os.getenv("VT_API_KEY")

VT_SCAN_URL = "https://www.virustotal.com/api/v3/urls"
VT_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/"

st.set_page_config(
    page_title="URL Shield",
    page_icon="🛡️",
    layout="centered"
)

# -----------------------------
# CUSTOM UI
# -----------------------------

st.title("🛡️ URL SHIELD")
st.caption("Cybersecurity | Phishing & URL Threat Detection")

st.markdown("""
Check suspicious URLs using local security
heuristics and VirusTotal threat intelligence.
""")

st.divider()

# -----------------------------
# LOCAL URL ANALYSIS
# -----------------------------

def local_analysis(url):

    score = 0
    findings = []

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # Check IP address
    try:
        ipaddress.ip_address(hostname)
        score += 25
        findings.append("Uses an IP address instead of a domain")
    except ValueError:
        pass

    # Check HTTPS
    if parsed.scheme != "https":
        score += 10
        findings.append("Does not use HTTPS")

    # Check @ symbol
    if "@" in url:
        score += 20
        findings.append("Contains an @ symbol")

    # Check URL length
    if len(url) > 75:
        score += 10
        findings.append("Unusually long URL")

    # Suspicious keywords
    keywords = [
        "login", "verify", "account",
        "update", "secure", "banking",
        "password", "confirm"
    ]

    for keyword in keywords:
        if keyword in url.lower():
            score += 5
            findings.append(
                f"Suspicious keyword: {keyword}"
            )

    # Check subdomains
    if len(hostname.split(".")) > 3:
        score += 15
        findings.append("Multiple subdomains")

    score = min(score, 100)

    return score, findings


# -----------------------------
# VIRUSTOTAL SCAN
# -----------------------------

def scan_virustotal(url):

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.post(
        VT_SCAN_URL,
        headers=headers,
        data={"url": url},
        timeout=30
    )

    response.raise_for_status()

    return response.json()["data"]["id"]


# -----------------------------
# GET ANALYSIS REPORT
# -----------------------------

def get_report(analysis_id):

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(
        VT_ANALYSIS_URL + analysis_id,
        headers=headers,
        timeout=30
    )

    response.raise_for_status()

    return response.json()["data"]["attributes"]


# -----------------------------
# URL INPUT
# -----------------------------

with st.form("url_form"):

    user_url = st.text_input(
        "Enter URL to analyse",
        placeholder="https://example.com"
    )

    submitted = st.form_submit_button(
        "🔍 Scan URL",
        use_container_width=True
    )


# -----------------------------
# HANDLE SCAN
# -----------------------------

if submitted:

    if not user_url.strip():

        st.warning("Please enter a URL.")

    else:

        if not user_url.startswith(
            ("http://", "https://")
        ):
            user_url = "https://" + user_url

        parsed = urlparse(user_url)

        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or not re.match(
                r"^[a-zA-Z0-9.-]+$",
                parsed.hostname
            )
        ):
            st.error("Please enter a valid URL.")

        elif not API_KEY:

            st.error("VirusTotal API key not configured.")

        else:

            st.session_state["url"] = user_url

            score, findings = local_analysis(user_url)

            st.session_state["local_score"] = score
            st.session_state["findings"] = findings

            try:

                with st.spinner(
                    "Submitting URL to VirusTotal..."
                ):

                    analysis_id = scan_virustotal(
                        user_url
                    )

                st.session_state["analysis_id"] = analysis_id
                st.session_state["report"] = None

                st.success("URL successfully submitted!")

            except requests.exceptions.HTTPError as e:

                st.error(
                    f"VirusTotal API error: {e}"
                )

            except requests.exceptions.RequestException as e:

                st.error(
                    f"Connection error: {e}"
                )

            except Exception as e:

                st.error(f"Unexpected error: {e}")


# -----------------------------
# DISPLAY RESULTS
# -----------------------------

if "url" in st.session_state:

    st.divider()

    st.subheader("Local Security Analysis")

    st.write("Analysed URL:")
    st.code(st.session_state["url"])

    score = st.session_state["local_score"]

    st.metric(
        "Local Risk Score",
        f"{score}/100"
    )

    if st.session_state["findings"]:

        for finding in st.session_state["findings"]:
            st.warning(finding)

    else:

        st.success(
            "No suspicious local indicators detected."
        )

    st.divider()

    st.subheader("VirusTotal Threat Intelligence")

    if "analysis_id" in st.session_state:

        if st.button("🔄 Check VirusTotal Results"):

            try:

                with st.spinner("Retrieving analysis..."):

                    report = get_report(
                        st.session_state["analysis_id"]
                    )

                st.session_state["report"] = report

            except requests.exceptions.RequestException as e:

                st.error(f"Could not retrieve report: {e}")

        report = st.session_state.get("report")

        if report:

            status = report.get("status", "unknown")

            st.write("Analysis status:", status)

            if status == "completed":

                stats = report.get("stats", {})

                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
                undetected = stats.get("undetected", 0)

                col1, col2 = st.columns(2)

                col1.metric("🔴 Malicious", malicious)
                col2.metric("🟠 Suspicious", suspicious)

                col3, col4 = st.columns(2)

                col3.metric("🟢 Harmless", harmless)
                col4.metric("⚪ Undetected", undetected)

                if malicious > 0:
                    st.error(
                        "WARNING: VirusTotal detected "
                        "malicious indicators."
                    )

                elif suspicious > 0:
                    st.warning(
                        "Caution: Suspicious indicators detected."
                    )

                else:
                    st.success(
                        "No malicious or suspicious detections "
                        "reported by the engines."
                    )

            else:

                st.info(
                    "Analysis is still processing. "
                    "Click Check VirusTotal Results again shortly."
                )

        else:

            st.info(
                "Click Check VirusTotal Results to retrieve "
                "the scan report."
            )

st.divider()

st.caption(
    "URL Shield | Educational Cybersecurity Project | "
    "Powered by VirusTotal API v3"
)
