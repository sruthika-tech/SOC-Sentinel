import streamlit as st
import pandas as pd
from datetime import datetime, timedelta

st.set_page_config(page_title="SOC Sentinel", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.stApp { background-color: #091321; color: white; }
h1, h2, h3 { color: #00d4ff !important; }
div[data-testid="stMetric"] {
    background: #15263b; padding: 15px; border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)


def sample_data():
    now = datetime.now()
    rows = []

    for i in range(12):
        rows.append({
            "timestamp": now - timedelta(minutes=30-i),
            "username": f"user{i % 4}",
            "ip": f"192.168.1.{10+i}",
            "status": "success"
        })

    for i in range(8):
        rows.append({
            "timestamp": now - timedelta(minutes=12-i),
            "username": "admin",
            "ip": "203.0.113.25",
            "status": "failed"
        })

    rows.append({
        "timestamp": now - timedelta(minutes=3),
        "username": "admin",
        "ip": "203.0.113.25",
        "status": "success"
    })

    for i in range(5):
        rows.append({
            "timestamp": now - timedelta(minutes=10-i),
            "username": f"target{i}",
            "ip": "198.51.100.40",
            "status": "failed"
        })

    return pd.DataFrame(rows)


def analyze_logs(df):
    df = df.copy()
    required = {"timestamp", "username", "ip", "status"}

    if not required.issubset(df.columns):
        raise ValueError(
            "CSV must contain timestamp, username, ip and status columns."
        )

    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce", utc=True
    )
    df["username"] = df["username"].fillna("unknown").astype(str)
    df["ip"] = df["ip"].fillna("unknown").astype(str).str.strip()
    df["status"] = (
        df["status"].fillna("").astype(str).str.lower().str.strip()
    )

    df = df.dropna(subset=["timestamp"])
    df = df[df["ip"] != ""]

    failed_status = ["failed", "failure", "fail", "0", "false"]
    success_status = ["success", "successful", "succeeded", "1", "true"]

    failed = df[df["status"].isin(failed_status)]
    success = df[df["status"].isin(success_status)]
    alerts = []

    for ip, group in failed.groupby("ip"):
        if len(group) >= 5:
            alerts.append({
                "IP Address": ip,
                "Threat": "Possible brute-force attack",
                "Severity": "HIGH",
                "Evidence": f"{len(group)} failed login attempts"
            })

    for ip, group in df.groupby("ip"):
        usernames = group["username"].nunique()
        if usernames >= 4:
            alerts.append({
                "IP Address": ip,
                "Threat": "Multiple username attempts",
                "Severity": "MEDIUM",
                "Evidence": f"{usernames} different usernames"
            })

    for ip, group in df.groupby("ip"):
        group = group.sort_values("timestamp")
        failed_before = 0

        for _, row in group.iterrows():
            if row["status"] in failed_status:
                failed_before += 1
            elif row["status"] in success_status and failed_before >= 5:
                alerts.append({
                    "IP Address": ip,
                    "Threat": "Success after repeated failures",
                    "Severity": "CRITICAL",
                    "Evidence": "Successful login after 5+ failures"
                })
                break

    return df, failed, success, pd.DataFrame(
        alerts, columns=["IP Address", "Threat", "Severity", "Evidence"]
    )


st.title("🛡️ SOC SENTINEL")
st.caption("Security Operations Center | Mini Threat Detection System")
st.markdown("---")

uploaded = st.file_uploader("Upload login logs (CSV)", type=["csv"])

if uploaded:
    try:
        data = pd.read_csv(uploaded)
    except Exception:
        st.error("Could not read this CSV file.")
        st.stop()
else:
    st.info("Showing simulated security logs. Upload your own CSV to analyze it.")
    data = sample_data()

try:
    logs, failed, success, alerts = analyze_logs(data)
except ValueError as error:
    st.error(str(error))
    st.stop()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Events", len(logs))
c2.metric("Failed Logins", len(failed))
c3.metric("Successful Logins", len(success))
c4.metric("Threat Alerts", len(alerts))

st.markdown("---")
left, right = st.columns(2)

with left:
    st.subheader("Login Activity")
    activity = pd.DataFrame({
        "Login Type": ["Successful", "Failed"],
        "Count": [len(success), len(failed)]
    }).set_index("Login Type")
    st.bar_chart(activity)

with right:
    st.subheader("Threat Severity")
    if not alerts.empty:
        st.bar_chart(alerts["Severity"].value_counts())
    else:
        st.success("No suspicious patterns detected.")

st.markdown("---")
st.subheader("🚨 Threat Intelligence Alerts")

if alerts.empty:
    st.success("No alerts generated from the analyzed logs.")
else:
    st.dataframe(alerts, use_container_width=True)
    st.download_button(
        "Download Threat Report",
        alerts.to_csv(index=False).encode("utf-8"),
        file_name="soc_threat_report.csv",
        mime="text/csv"
    )

st.markdown("---")
st.subheader("📋 Login Event Records")
st.dataframe(logs, use_container_width=True)
st.caption(
    "Educational security monitoring prototype. Heuristic alerts are "
    "indicators for investigation, not proof of an attack."
)
