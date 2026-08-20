import streamlit as st
import pandas as pd
from analyzer import analyze_url


# -------------------------------------------------
# PAGE CONFIGURATION
# -------------------------------------------------

st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide"
)


# -------------------------------------------------
# CUSTOM CSS
# -------------------------------------------------

st.markdown("""
<style>

.main-title {
    font-size: 42px;
    font-weight: 800;
    text-align: center;
    margin-bottom: 0px;
}

.subtitle {
    text-align: center;
    font-size: 18px;
    opacity: 0.7;
    margin-bottom: 30px;
}

.metric-card {
    padding: 15px;
    border-radius: 10px;
    border: 1px solid #444;
}

.footer {
    text-align: center;
    margin-top: 50px;
    opacity: 0.6;
    font-size: 14px;
}

</style>
""", unsafe_allow_html=True)


# -------------------------------------------------
# HEADER
# -------------------------------------------------

st.markdown(
    '<div class="main-title">🛡️ PhishGuard AI</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'Intelligent Phishing URL Detection & Cyber Threat Analysis System'
    '</div>',
    unsafe_allow_html=True
)


# -------------------------------------------------
# SIDEBAR
# -------------------------------------------------

with st.sidebar:

    st.title("🔐 Security Console")

    st.divider()

    st.subheader("About")

    st.write(
        """
        PhishGuard AI analyzes URLs using multiple
        cybersecurity indicators and generates an
        explainable phishing risk score.
        """
    )

    st.divider()

    st.subheader("Detection Engine")

    st.write("✅ HTTPS Analysis")
    st.write("✅ IP-Based URL Detection")
    st.write("✅ Phishing Keywords")
    st.write("✅ Suspicious TLD")
    st.write("✅ URL Entropy")
    st.write("✅ Domain Pattern Analysis")
    st.write("✅ URL Shortener Detection")

    st.divider()

    st.caption("PhishGuard AI v1.0")


# -------------------------------------------------
# URL INPUT
# -------------------------------------------------

st.subheader("🔎 Analyze a Suspicious URL")

url = st.text_input(
    "Enter URL",
    placeholder="Example: http://example.com/login/verify-account"
)


# -------------------------------------------------
# ANALYZE BUTTON
# -------------------------------------------------

if st.button("🛡️ ANALYZE URL", use_container_width=True):

    if not url.strip():

        st.warning("⚠️ Please enter a URL first.")

    else:

        with st.spinner("Analyzing cybersecurity indicators..."):

            report = analyze_url(url)

        st.success("Analysis completed successfully!")


        # -------------------------------------------------
        # RISK SCORE SECTION
        # -------------------------------------------------

        st.divider()

        st.subheader("🚨 Threat Assessment")

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric(
                "Risk Score",
                f"{report['risk_score']}/100"
            )

        with col2:
            st.metric(
                "Threat Level",
                report["risk_level"]
            )

        with col3:
            st.metric(
                "Protocol",
                report["protocol"]
            )

        with col4:
            st.metric(
                "URL Entropy",
                report["entropy"]
            )


        # -------------------------------------------------
        # RISK PROGRESS BAR
        # -------------------------------------------------

        st.subheader("📊 Risk Score Visualization")

        st.progress(report["risk_score"] / 100)

        st.markdown(
            f"""
            ### {report['risk_emoji']} {report['risk_level']}
            """
        )


        # -------------------------------------------------
        # URL INFORMATION
        # -------------------------------------------------

        st.divider()

        st.subheader("🌐 URL Information")

        info_col1, info_col2 = st.columns(2)

        with info_col1:
            st.write("**Analyzed URL:**")
            st.code(report["url"])

            st.write("**Domain:**")
            st.code(report["domain"])

        with info_col2:
            st.write("**URL Length:**")
            st.code(f"{report['url_length']} characters")

            st.write("**Analysis Status:**")
            st.code(report["analysis_status"])


        # -------------------------------------------------
        # SECURITY FINDINGS
        # -------------------------------------------------

        st.divider()

        st.subheader("🔍 Security Findings")

        if report["findings"]:

            findings_data = []

            for finding in report["findings"]:

                findings_data.append({
                    "Security Check": finding["check"],
                    "Status": finding["status"],
                    "Risk Points": finding["points"],
                    "Detection Details": finding["message"]
                })

            df = pd.DataFrame(findings_data)

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

        else:

            st.success(
                "🟢 No suspicious phishing indicators were detected."
            )


        # -------------------------------------------------
        # DETECTED KEYWORDS
        # -------------------------------------------------

        st.divider()

        st.subheader("🚩 Detected Suspicious Keywords")

        if report["detected_keywords"]:

            keyword_text = " | ".join(
                report["detected_keywords"]
            )

            st.warning(keyword_text)

        else:

            st.success("No suspicious keywords detected.")


        # -------------------------------------------------
        # FINAL SECURITY SUMMARY
        # -------------------------------------------------

        st.divider()

        st.subheader("📝 AI Security Assessment")

        if report["risk_level"] == "SAFE":

            st.success(report["summary"])

        elif report["risk_level"] == "SUSPICIOUS":

            st.warning(report["summary"])

        elif report["risk_level"] == "HIGH RISK":

            st.warning(report["summary"])

        else:

            st.error(report["summary"])


        # -------------------------------------------------
        # TECHNICAL DISCLAIMER
        # -------------------------------------------------

        st.divider()

        st.info(
            """
            ⚠️ **Security Disclaimer:** PhishGuard AI uses heuristic
            and rule-based analysis. The results should be treated as
            a security assessment, not a guarantee that a URL is safe
            or malicious.
            """
        )


# -------------------------------------------------
# FOOTER
# -------------------------------------------------

st.markdown(
    """
    <div class="footer">
        🛡️ PhishGuard AI | Intelligent Cyber Threat Analysis System<br>
        Built for Cybersecurity Research & Educational Purposes
    </div>
    """,
    unsafe_allow_html=True
)