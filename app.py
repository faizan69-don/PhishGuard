from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from url_analyzer import analyze_url, save_report


REPORT_FILE = Path("analysis_report.csv")

st.set_page_config(
    page_title="PhishGuard",
    page_icon="🛡️",
    layout="wide",
)

# Make the Streamlit page transparent so the animated layer can show through.
st.markdown(
    """
    <style>
    html, body, [data-testid="stAppViewContainer"] {
        background: transparent !important;
    }

    [data-testid="stHeader"] {
        background: transparent !important;
    }

    [data-testid="stMain"] {
        position: relative;
        z-index: 1;
        background: transparent !important;
    }

    .block-container {
        background: rgba(20, 12, 34, 0.78);
        border: 1px solid rgba(255, 63, 129, 0.25);
        border-radius: 16px;
        padding: 2rem;
        margin-top: 2rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Vanta background layer.
components.html(
    """
    <div id="vanta-bg" style="width:100%; height:100%;"></div>

    <script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r134/three.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/vanta@latest/dist/vanta.net.min.js"></script>

    <script>
    const frame = window.frameElement;

    if (frame) {
        frame.style.position = "fixed";
        frame.style.inset = "0";
        frame.style.width = "100vw";
        frame.style.height = "100vh";
        frame.style.border = "0";
        frame.style.zIndex = "0";
        frame.style.pointerEvents = "none";
    }

    VANTA.NET({
        el: "#vanta-bg",
        mouseControls: true,
        touchControls: true,
        gyroControls: false,
        minHeight: window.innerHeight,
        minWidth: window.innerWidth,
        scale: 1.00,
        scaleMobile: 1.00,
        color: 0xff3f81,
        backgroundColor: 0x23153c,
        points: 10,
        maxDistance: 20,
        spacing: 15,
        showDots: true
    });
    </script>
    """,
    height=1,
)

st.title("🛡️ PhishGuard")
st.caption(
    "URL threat analysis using heuristic checks. "
    "Detected indicators are not proof that a website is malicious."
)

st.divider()

st.subheader("Analyze a URL")

with st.form("url_analysis_form"):
    url = st.text_input(
        "Enter a URL",
        placeholder="https://example.com",
    )
    analyze_clicked = st.form_submit_button("🔍 Analyze URL", type="primary")

if analyze_clicked:
    if not url.strip():
        st.warning("Please enter a URL first.")
    else:
        with st.spinner("Analyzing URL..."):
            indicators = analyze_url(url.strip())
            save_report(url.strip(), indicators)

        st.subheader("Analysis result")

        if indicators:
            st.warning("Suspicious indicators detected")
            for indicator in indicators:
                st.write(f"- {indicator}")
        else:
            st.success("No suspicious indicators detected.")

if REPORT_FILE.exists():
    st.divider()
    st.subheader("Analysis history")

    try:
        report = pd.read_csv(REPORT_FILE)

        total_urls = len(report)
        flagged_urls = (
            report["suspicious_indicators"].fillna("").ne("None").sum()
            if "suspicious_indicators" in report.columns
            else 0
        )

        metric1, metric2 = st.columns(2)
        metric1.metric("URLs analyzed", total_urls)
        metric2.metric("URLs with indicators", int(flagged_urls))

        st.dataframe(report, width="stretch")

        st.download_button(
            label="⬇️ Download CSV report",
            data=REPORT_FILE.read_bytes(),
            file_name="analysis_report.csv",
            mime="text/csv",
        )

    except (pd.errors.EmptyDataError, pd.errors.ParserError):
        st.info("The report file exists but could not be read as a CSV.")