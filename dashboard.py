
"""Mini-SOC Security Monitoring Dashboard."""

import json
from pathlib import Path
from collections import Counter

import streamlit as st


# --------------------------------------------------
# Configuration
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_REPORT = BASE_DIR / "reports" / "alerts.json"

st.set_page_config(
    page_title="Mini-SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# --------------------------------------------------
# Styling
# --------------------------------------------------

st.markdown(
    """
    <style>
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }

    [data-testid="stMetric"] {
        background-color: #172033;
        border: 1px solid #29364d;
        padding: 18px;
        border-radius: 12px;
    }

    div[data-testid="stMetricValue"] {
        color: #60a5fa;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# --------------------------------------------------
# Data Loading
# --------------------------------------------------

@st.cache_data(ttl=5)
def load_report(report_path: str):
    path = Path(report_path)

    if not path.is_file():
        return None, f"Report file not found: {path}"

    try:
        with path.open("r", encoding="utf-8") as file:
            report = json.load(file)

        if not isinstance(report, dict):
            return None, "Invalid report format."

        if not isinstance(report.get("alerts", []), list):
            return None, "Invalid alerts data."

        return report, None

    except json.JSONDecodeError:
        return None, "The report contains invalid JSON."

    except OSError as exc:
        return None, f"Could not read report: {exc}"


# --------------------------------------------------
# Header
# --------------------------------------------------

st.title("🛡️ Mini-SOC")
st.caption("Security Monitoring & Threat Detection Platform")

st.divider()


# --------------------------------------------------
# Sidebar
# --------------------------------------------------

st.sidebar.title("⚙️ Dashboard Settings")

report_path = st.sidebar.text_input(
    "Report Location",
    value=str(DEFAULT_REPORT),
)

if st.sidebar.button("🔄 Refresh Dashboard", use_container_width=True):
    st.cache_data.clear()
    st.rerun()

st.sidebar.divider()

st.sidebar.markdown("### System Information")
st.sidebar.write("Platform: Mini-SOC")
st.sidebar.write("Detection: SSH Authentication")
st.sidebar.write("Mode: Report Analysis")

st.sidebar.caption(
    "Dashboard currently displays saved reports, "
    "not real-time monitoring."
)


# --------------------------------------------------
# Load Report
# --------------------------------------------------

report, error = load_report(report_path)

if error:
    st.warning(error)

    st.info(
        "Generate a report first by running:\n\n"
        "`python -m minisoc --input sample_data/auth.log`"
    )

    st.stop()


alerts = report.get("alerts", [])

events_parsed = report.get("events_parsed", 0)
alerts_generated = report.get("alerts_generated", len(alerts))

source = report.get("source", "Unknown")


# --------------------------------------------------
# Overview
# --------------------------------------------------

st.subheader("📊 Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "Events Parsed",
    events_parsed,
)

col2.metric(
    "Total Alerts",
    alerts_generated,
)

high_count = sum(
    1 for alert in alerts
    if str(alert.get("severity", "")).upper() == "HIGH"
)

medium_count = sum(
    1 for alert in alerts
    if str(alert.get("severity", "")).upper() == "MEDIUM"
)

col3.metric(
    "High Severity",
    high_count,
)

col4.metric(
    "Medium Severity",
    medium_count,
)

st.caption(f"Log Source: {source}")

st.divider()


# --------------------------------------------------
# Severity Analysis
# --------------------------------------------------

st.subheader("🚨 Alert Severity Distribution")

severity_counts = Counter(
    str(alert.get("severity", "UNKNOWN")).upper()
    for alert in alerts
)

chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.markdown("#### Severity Breakdown")

    if severity_counts:
        st.bar_chart(
            dict(severity_counts),
            horizontal=True,
        )
    else:
        st.info("No alerts available.")

with chart_col2:
    st.markdown("#### Alert Statistics")

    st.write(f"🔴 High: {high_count}")
    st.write(f"🟠 Medium: {medium_count}")
    st.write(
        f"⚪ Other: "
        f"{len(alerts) - high_count - medium_count}"
    )

    if alerts_generated == 0:
        st.success("No suspicious activity detected.")
    else:
        st.warning(
            f"{alerts_generated} security alert(s) generated."
        )

st.divider()


# --------------------------------------------------
# Source IP Analysis
# --------------------------------------------------

st.subheader("🌐 Source IP Analysis")

ip_counts = Counter(
    alert.get("source_ip", "Unknown")
    for alert in alerts
)

if ip_counts:
    st.bar_chart(
        dict(ip_counts),
        horizontal=True,
    )
else:
    st.info("No suspicious source IPs found.")


st.divider()


# --------------------------------------------------
# Security Alerts Table
# --------------------------------------------------

st.subheader("📋 Security Alerts")

if alerts:

    table_data = []

    for alert in alerts:
        table_data.append({
            "Alert ID": alert.get("alert_id", "N/A"),
            "Rule": alert.get("rule_id", "N/A"),
            "Title": alert.get("title", "N/A"),
            "Severity": alert.get("severity", "UNKNOWN"),
            "Source IP": alert.get("source_ip", "N/A"),
            "Failed Attempts": alert.get("failed_attempts", 0),
            "First Seen": alert.get("first_seen", "N/A"),
            "Last Seen": alert.get("last_seen", "N/A"),
        })

    st.dataframe(
        table_data,
        use_container_width=True,
        hide_index=True,
    )

    st.divider()

    # --------------------------------------------------
    # Alert Details
    # --------------------------------------------------

    st.subheader("🔍 Alert Investigation")

    alert_options = {
        f"{alert.get('severity', 'UNKNOWN')} | "
        f"{alert.get('title', 'Unknown Alert')} | "
        f"{alert.get('source_ip', 'Unknown')}": index
        for index, alert in enumerate(alerts)
    }

    selected_alert = st.selectbox(
        "Select an alert to investigate",
        options=list(alert_options.keys()),
    )

    selected_index = alert_options[selected_alert]
    alert = alerts[selected_index]

    detail_col1, detail_col2 = st.columns(2)

    with detail_col1:
        st.markdown("#### Alert Information")

        st.write("**Rule ID:**", alert.get("rule_id"))
        st.write("**Severity:**", alert.get("severity"))
        st.write("**Source IP:**", alert.get("source_ip"))
        st.write(
            "**Failed Attempts:**",
            alert.get("failed_attempts")
        )
        st.write("**First Seen:**", alert.get("first_seen"))
        st.write("**Last Seen:**", alert.get("last_seen"))

    with detail_col2:
        st.markdown("#### Affected Usernames")

        usernames = alert.get("usernames", [])

        if usernames:
            for username in usernames:
                st.write(f"• {username}")
        else:
            st.write("No usernames recorded.")

        st.markdown("#### Recommendation")

        st.info(
            alert.get(
                "recommendation",
                "No recommendation available."
            )
        )

    with st.expander("View Alert Evidence"):
        st.json(alert.get("evidence", {}))

    with st.expander("View Complete Alert JSON"):
        st.json(alert)

else:
    st.success("No security alerts to investigate.")


# --------------------------------------------------
# Footer
# --------------------------------------------------

st.divider()

st.caption(
    "Mini-SOC | Educational Security Monitoring Project"
)

st.caption(
    "Detection results are indicators for investigation, "
    "not proof of a successful compromise."
)
