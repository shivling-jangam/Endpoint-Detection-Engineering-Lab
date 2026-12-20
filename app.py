
import streamlit as st
import pandas as pd

from endpoint_lab.log_parser import load_events, summarize_events
from endpoint_lab.detection.engine import run_detections
from endpoint_lab.reporting import export_reports
import json


st.set_page_config(
    page_title="Endpoint Detection Engineering Lab",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Endpoint Detection Engineering Lab")
st.caption("Windows Endpoint Monitoring | Detection Engineering | Threat Hunting")

st.warning(
    "SYNTHETIC LAB ENVIRONMENT — All events, alerts, users, "
    "and endpoints are simulated."
)

events = load_events("data/sample_logs/windows_events.json")
summary = summarize_events(events)
alerts = run_detections(events)

alert_df = pd.DataFrame(alerts)

# ---------------- METRICS ----------------

st.subheader("Security Operations Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", summary["total_events"])
col2.metric("Generated Alerts", len(alerts))
col3.metric("Monitored Endpoints", summary["unique_computers"])
col4.metric("Synthetic Events", summary["synthetic_events"])

st.divider()

# ---------------- SEVERITY ----------------

st.subheader("Alert Severity Distribution")

severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

severity_counts = (
    alert_df["severity"]
    .value_counts()
    .reindex(severity_order, fill_value=0)
)

chart_col, summary_col = st.columns([2, 1])

with chart_col:
    st.bar_chart(severity_counts)

with summary_col:
    st.markdown("**Severity Breakdown**")
    for severity, count in severity_counts.items():
        st.write(f"{severity}: **{count}**")

st.divider()

# ---------------- FILTERS ----------------

st.subheader("Endpoint Detection Alerts")

filter1, filter2 = st.columns(2)

with filter1:
    selected_severity = st.multiselect(
        "Filter by severity",
        options=severity_order,
        default=["HIGH", "MEDIUM", "LOW"]
    )

with filter2:
    endpoints = sorted(alert_df["computer"].unique())

    selected_endpoint = st.multiselect(
        "Filter by endpoint",
        options=endpoints,
        default=endpoints
    )

search_text = st.text_input(
    "Search alerts",
    placeholder="Search title, user, rule ID, or MITRE technique..."
)

filtered_alerts = alert_df[
    alert_df["severity"].isin(selected_severity)
    & alert_df["computer"].isin(selected_endpoint)
].copy()

if search_text:
    searchable = (
        filtered_alerts[
            ["title", "user", "rule_id", "mitre_attack", "computer"]
        ]
        .fillna("")
        .astype(str)
        .agg(" ".join, axis=1)
    )

    filtered_alerts = filtered_alerts[
        searchable.str.contains(search_text, case=False, regex=False)
    ]

display_columns = [
    "alert_id",
    "severity",
    "title",
    "computer",
    "user",
    "rule_id",
    "mitre_attack"
]

st.caption(f"Showing {len(filtered_alerts)} of {len(alert_df)} alerts")

st.dataframe(
    filtered_alerts[display_columns],
    width="stretch",
    hide_index=True
)

st.divider()

# ---------------- EVENT SUMMARY ----------------

st.subheader("Windows Event Telemetry")

event_df = pd.DataFrame(
    list(summary["event_counts"].items()),
    columns=["Windows Event ID", "Event Count"]
)

event_df["Windows Event ID"] = (
    "Event ID " + event_df["Windows Event ID"].astype(str)
)

event_col1, event_col2 = st.columns(2)

with event_col1:
    st.dataframe(
        event_df,
        width="stretch",
        hide_index=True
    )

with event_col2:
    st.bar_chart(
        event_df.set_index("Windows Event ID")
    )

st.divider()

# ---------------- INVESTIGATION ----------------

st.subheader("Alert Investigation")

if not filtered_alerts.empty:

    alert_options = {
        f"{row['alert_id']} | {row['title']}": row["alert_id"]
        for _, row in filtered_alerts.iterrows()
    }

    selected_label = st.selectbox(
        "Select an alert to investigate",
        list(alert_options.keys())
    )

    selected_id = alert_options[selected_label]

    details = filtered_alerts[
        filtered_alerts["alert_id"] == selected_id
    ].iloc[0]

    detail1, detail2, detail3 = st.columns(3)

    detail1.metric("Severity", details["severity"])
    detail2.metric("Rule ID", details["rule_id"])
    detail3.metric("Windows Event ID", details["event_id"])

    st.markdown("**Detection Description**")
    st.info(details["description"])

    left, right = st.columns(2)

    with left:
        st.markdown("**Endpoint Information**")
        st.write("Computer:", details["computer"])
        st.write("User:", details["user"])
        st.write("Timestamp:", details["timestamp"])

    with right:
        st.markdown("**Threat Intelligence Context**")
        st.write("MITRE ATT&CK:", details["mitre_attack"])
        st.write("Synthetic Alert:", details["simulation"])

else:
    st.info("No alerts match the selected filters.")

st.divider()

st.caption(
    "Endpoint Detection Engineering Lab | "
    "Python + Pandas + Streamlit | Synthetic Windows Telemetry"
)
# ---------------- REPORT EXPORT ----------------

st.divider()

st.subheader("Automated Investigation Reports")

report_files = export_reports(alerts, summary)

report_col1, report_col2 = st.columns(2)

with report_col1:
    with open(report_files["csv"], "rb") as file:
        st.download_button(
            label="Download CSV Alert Report",
            data=file,
            file_name="endpoint_alerts.csv",
            mime="text/csv",
            width="stretch"
        )

with report_col2:
    with open(report_files["json"], "rb") as file:
        st.download_button(
            label="Download JSON Investigation Report",
            data=file,
            file_name="endpoint_alerts.json",
            mime="application/json",
            width="stretch"
        )
