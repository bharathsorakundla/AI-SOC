import re

import pandas as pd
import streamlit as st

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav
from utils import render_empty_state, render_mitre_widget, severity_chip

st.set_page_config(
    page_title="AI-SOC | Live Alerts",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)
apply_enterprise_theme()

check_auth()
st.session_state["current_page"] = "alerts"

render_sidebar_nav("alerts")
render_user_profile()

api = SOCAPI()

ALERTS_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:2.95rem 1.95rem 1.25rem 1.95rem!important;}"
    "section[data-testid='stMain'] h1{margin:0!important;line-height:1.15!important;"
    "overflow:visible!important;position:relative;z-index:1;font-weight:750!important;"
    "font-size:2.1rem!important;letter-spacing:-0.02em!important;color:#f8fafc!important;}"
    "section[data-testid='stMain'] div[data-testid='stHeading'],"
    "section[data-testid='stMain'] div[data-testid='stHeading'] h1{"
    "overflow:visible!important;line-height:1.15!important;}"
    ".page-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.3rem 0;line-height:1.3;}"
    ".page-title-row{display:flex;align-items:center;gap:0.65rem;margin:0 0 0.25rem 0;}"
    ".page-description{color:#94a3b8;font-size:0.9rem;margin:0 0 0.85rem 0;line-height:1.45;}"
    ".kpi-card{background:linear-gradient(180deg,rgba(15,23,42,0.96),rgba(10,16,29,0.98));"
    "border:1px solid #1e293b;border-left:3px solid #3b82f6;border-radius:10px;"
    "padding:0.78rem 1.0rem;min-height:74px;display:flex;flex-direction:column;justify-content:space-between;}"
    ".kpi-card.crit{border-left-color:#ef4444;}"
    ".kpi-card.high{border-left-color:#f97316;}"
    ".kpi-card.ok{border-left-color:#22c55e;}"
    ".kpi-label{font-size:0.68rem;color:#94a3b8;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;}"
    ".kpi-val{font-size:1.55rem;font-weight:750;color:#f8fafc;line-height:1.1;margin-top:0.2rem;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:0.9rem 1.05rem!important;}"
    ".alert-header{color:#7da8e8;font-size:0.7rem;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;}"
    ".alert-time{font-size:0.78rem;font-family:JetBrains Mono,Consolas,monospace;white-space:nowrap;"
    "color:#e2e8f0;padding-right:0.5rem;}"
    ".alert-agent{font-size:0.82rem;font-weight:700;white-space:nowrap;overflow:hidden;"
    "text-overflow:ellipsis;color:#f1f5f9;}"
    ".alert-row-wrap{border-left:3px solid #334155;padding-left:0.55rem;margin:0.15rem 0;}"
    ".alert-row-wrap.sev-crit{border-left-color:#ef4444;}"
    ".alert-row-wrap.sev-high{border-left-color:#f97316;}"
    ".alert-row-wrap.sev-med{border-left-color:#f59e0b;}"
    ".alert-row-wrap.sev-low{border-left-color:#22c55e;}"
    ".alert-divider{margin:0.35rem 0!important;border-color:#1e293b!important;}"
    ".section-inline{display:flex;align-items:center;gap:0.45rem;font-size:0.95rem;font-weight:700;color:#f8fafc;}"
    "section[data-testid='stMain'] div.stDownloadButton > button,"
    "section[data-testid='stMain'] div.stButton > button{border-radius:8px;border:1px solid #334155;"
    "background:#111827;color:#e2e8f0;font-size:0.79rem;font-weight:650;min-height:36px;}"
    "section[data-testid='stMain'] div.stDownloadButton > button:hover,"
    "section[data-testid='stMain'] div.stButton > button:hover{border-color:#3b82f6;color:#ffffff;}"
    "section[data-testid='stMain'] div[data-testid='stExpander']{border:1px solid #263244;border-radius:8px;"
    "background:rgba(17,24,39,0.62);margin:0.06rem 0!important;}"
    "section[data-testid='stMain'] div[data-testid='stExpander'] details summary{padding-top:0.4rem;padding-bottom:0.4rem;}"
    "button[data-baseweb='tab']{font-size:0.75rem!important;font-weight:650!important;}"
    ".page-info{text-align:center;color:#94a3b8;padding:6px;font-size:0.82rem;}"
    "</style>"
)
st.markdown(ALERTS_CSS, unsafe_allow_html=True)

st.session_state.setdefault("page_number", 0)
st.session_state.setdefault("ai_analysis_cache", {})
st.session_state.setdefault("alerts_search", "")
st.session_state.setdefault("alerts_window", "All Time")
st.session_state.setdefault("alerts_agent", "All Agents")
st.session_state.setdefault("alerts_min_sev", 0)
st.session_state.setdefault("alerts_page_size", 100)


def safe(value, default=""):
    if value is None:
        return default
    if isinstance(value, (list, tuple, set)):
        return value
    if hasattr(value, "size") and value.size == 0:
        return default
    try:
        result = pd.isna(value)
        if isinstance(result, bool):
            return default if result else value
        if hasattr(result, "all"):
            try:
                return default if bool(result.all()) else value
            except (TypeError, ValueError):
                return value
    except (TypeError, ValueError):
        return value
    return value


def text_value(value, default=""):
    value = safe(value, default)
    if value is None:
        return default
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(x) for x in value)
    return str(value)


def list_value(value):
    value = safe(value, [])
    if value is None:
        return []
    if hasattr(value, "tolist"):
        try:
            value = value.tolist()
        except Exception:
            pass
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(x) for x in value if x is not None and str(x).strip()]
    return []


def normalize_alerts(data):
    if not isinstance(data, list) or not data:
        return pd.DataFrame()

    df = pd.DataFrame(data)
    mapping = {
        "agent_name": ["agent_name", "agent", "hostname", "endpoint"],
        "severity": ["severity", "level", "rule_level"],
        "created_at": ["created_at", "timestamp", "time", "event_time"],
        "description": ["description", "message", "msg", "full_log"],
        "rule_id": ["rule_id", "rule.id"],
        "wazuh_id": ["wazuh_id", "alert_id", "id"],
        "incident_id": ["incident_id", "incident_sid"],
        "mitre_ids": ["mitre_ids"],
        "mitre_techniques": ["mitre_techniques"],
        "mitre_tactics": ["mitre_tactics"],
    }

    for target, sources in mapping.items():
        if target not in df.columns:
            for source in sources:
                if source in df.columns:
                    df[target] = df[source]
                    break

    for column in mapping:
        if column not in df.columns:
            df[column] = pd.NA

    df["created_at"] = pd.to_datetime(
        df["created_at"],
        errors="coerce",
        utc=True,
    ).dt.tz_convert("Asia/Kolkata")

    df["severity"] = pd.to_numeric(
        df["severity"],
        errors="coerce",
    ).astype("Int64")

    return df


def _kpi_card(label: str, value: str, variant: str = ""):
    cls = f"kpi-card {variant}".strip()
    st.markdown(
        f'<div class="{cls}"><div class="kpi-label">{label}</div>'
        f'<div class="kpi-val">{value}</div></div>',
        unsafe_allow_html=True,
    )


def apply_filters(df):
    agents = ["All Agents"]
    if not df.empty:
        agents += sorted(
            {
                str(x)
                for x in df["agent_name"]
                if pd.notna(x) and str(x).strip()
            }
        )

    if st.session_state.alerts_agent not in agents:
        st.session_state.alerts_agent = "All Agents"

    with st.container(border=True):
        f1, f2, f3, f4, f5, f6 = st.columns(
            [2.3, 1.35, 1.35, 1.45, 0.95, 0.95], gap="small", vertical_alignment="bottom"
        )
        with f1:
            search = st.text_input(
                "Search Logs",
                placeholder="IP, user, rule, description...",
                key="alerts_search",
            )
        with f2:
            time_window = st.selectbox(
                "Time Window",
                [
                    "All Time",
                    "Last 15 minutes",
                    "Last 1 hour",
                    "Last 6 hours",
                    "Last 24 hours",
                    "Last 48 hours",
                    "Last 7 days",
                ],
                key="alerts_window",
            )
        with f3:
            selected_agent = st.selectbox("Endpoint", agents, key="alerts_agent")
        with f4:
            minimum = st.select_slider(
                "Min Severity",
                options=[0, 3, 4, 5, 7, 8, 10, 12, 13, 15],
                key="alerts_min_sev",
            )
        with f5:
            page_size = st.selectbox("Rows", [25, 50, 100, 250], key="alerts_page_size")
        with f6:
            if st.button("Reset", use_container_width=True, key="alerts_reset_filters"):
                st.session_state.alerts_search = ""
                st.session_state.alerts_window = "All Time"
                st.session_state.alerts_agent = "All Agents"
                st.session_state.alerts_min_sev = 0
                st.session_state.page_number = 0
                st.rerun()

    if df.empty:
        return df, page_size

    result = df[df["severity"].fillna(-1) >= minimum].copy()

    window_map = {
        "Last 15 minutes": pd.Timedelta(minutes=15),
        "Last 1 hour": pd.Timedelta(hours=1),
        "Last 6 hours": pd.Timedelta(hours=6),
        "Last 24 hours": pd.Timedelta(hours=24),
        "Last 48 hours": pd.Timedelta(hours=48),
        "Last 7 days": pd.Timedelta(days=7),
    }
    if time_window in window_map:
        cutoff = pd.Timestamp.now(tz="Asia/Kolkata") - window_map[time_window]
        result = result[result["created_at"].notna() & (result["created_at"] >= cutoff)]

    if selected_agent != "All Agents":
        result = result[result["agent_name"].astype(str) == selected_agent]

    if search:
        mask = (
            result.astype(str)
            .apply(lambda col: col.str.contains(search, case=False, na=False, regex=False))
            .any(axis=1)
        )
        result = result[mask]

    return result, page_size


def render_ai(alert, index):
    alert_id = text_value(alert.get("wazuh_id")) or text_value(alert.get("id")) or f"row-{index}"
    incident_id = text_value(alert.get("incident_sid")) or text_value(alert.get("incident_id"))

    cached = st.session_state.ai_analysis_cache.get(alert_id)
    if cached:
        st.markdown(cached)
        return

    if not incident_id:
        st.warning("No incident ID is associated with this alert.")
        return

    copilot_svg = icon_svg("copilot", size=15, color="#60A5FA")
    st.markdown(
        f'<div style="display:flex;align-items:center;gap:0.4rem;margin-bottom:0.35rem;color:#cbd5e1;font-size:0.8rem;">'
        f'{copilot_svg}<span>Run AI forensic assessment for incident <code>{incident_id}</code></span></div>',
        unsafe_allow_html=True,
    )

    if not st.button("Generate Technical Assessment", key=f"ai_{alert_id}_{index}", use_container_width=True):
        return

    description = text_value(alert.get("description"))
    severity = text_value(alert.get("severity"))
    agent = text_value(alert.get("agent_name"))
    rule_id = text_value(alert.get("rule_id"))

    question = (
        "Analyze this real SOC alert using only the available telemetry. Do not invent evidence.\n\n"
        f"Description: {description}\n"
        f"Severity: {severity}\n"
        f"Agent: {agent}\n"
        f"Rule ID: {rule_id}\n\n"
        "Provide:\n"
        "1. Investigation Result\n"
        "2. Evidence\n"
        "3. Analyst Recommendation\n"
        "4. Recommended Next Investigation"
    )

    with st.status("Analyzing forensic evidence...", expanded=True) as status:
        st.write("Querying incident context...")
        response = api.chat_with_ai(incident_id=incident_id, question=question, history=[])

        if response and not response.startswith("Error:"):
            st.session_state.ai_analysis_cache[alert_id] = response
            status.update(label="Analysis Complete", state="complete")
            st.rerun()
        else:
            status.update(label="AI Core unavailable", state="error")
            st.error(response or "The AI core did not return a response.")


def render_intel(alert):
    try:
        iocs = api.get_ioc()
        if not isinstance(iocs, list):
            iocs = []

        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", str(alert.to_dict()))
        matches = [item for item in iocs if isinstance(item, dict) and item.get("ip") in ips]

        if not matches:
            st.info("No intelligence enrichment available for this event.")
            return

        for item in matches:
            ip = text_value(item.get("ip"))
            intel_svg = icon_svg("intel", size=15, color="#60A5FA")
            st.markdown(
                f'<div class="section-inline" style="margin:0.25rem 0;">{intel_svg}<span>Indicator: <code>{ip}</code></span></div>',
                unsafe_allow_html=True,
            )

            c1, c2, c3 = st.columns(3)
            with c1:
                st.metric("Risk Level", text_value(item.get("risk_level")) or "N/A")
            with c2:
                vt = item.get("vt_data")
                vt = vt if isinstance(vt, dict) else {}
                st.metric("VT Detections", text_value(vt.get("malicious")) or "N/A")
            with c3:
                abuse = item.get("abuse_data")
                abuse = abuse if isinstance(abuse, dict) else {}
                score = text_value(abuse.get("confidence_score"))
                st.metric("Abuse Score", f"{score}%" if score else "N/A")
    except Exception as exc:
        st.error(f"Threat intelligence lookup failed: {exc}")


def render_mitre(alert):
    mitre_ids = list_value(alert.get("mitre_ids"))
    if mitre_ids:
        render_mitre_widget(mitre_ids)
    else:
        st.warning("No TTPs mapped to this detection rule.")


def render_investigation(alert, index):
    t_ai, t_intel, t_mitre, t_raw = st.tabs(
        ["AI Forensics", "Threat Intel", "MITRE ATT&CK", "Raw Data"]
    )
    with t_ai:
        render_ai(alert, index)
    with t_intel:
        render_intel(alert)
    with t_mitre:
        render_mitre(alert)
    with t_raw:
        st.json(alert.to_dict())


def _severity_accent(severity) -> str:
    if pd.isna(severity):
        return ""
    val = int(severity)
    if val >= 13:
        return "sev-crit"
    if val >= 8:
        return "sev-high"
    if val >= 6:
        return "sev-med"
    return "sev-low"


def render_alert_row(row, index):
    severity = row.get("severity")
    accent_cls = _severity_accent(severity)

    st.markdown(f'<div class="alert-row-wrap {accent_cls}">', unsafe_allow_html=True)
    c1, c2, c3, c4 = st.columns([2.25, 1.3, 1.25, 5.2], gap="medium", vertical_alignment="center")

    timestamp = row.get("created_at")
    if pd.notna(timestamp):
        try:
            timestamp = timestamp.strftime("%d-%b-%Y %H:%M:%S")
        except Exception:
            timestamp = str(timestamp)
    else:
        timestamp = "N/A"

    agent = text_value(row.get("agent_name")) or "N/A"
    description = text_value(row.get("description")) or "N/A"

    with c1:
        st.markdown(f'<div class="alert-time">{timestamp}</div>', unsafe_allow_html=True)
    with c2:
        st.markdown(f'<div class="alert-agent">{agent}</div>', unsafe_allow_html=True)
    with c3:
        if pd.notna(severity):
            try:
                severity_chip(int(severity))
            except (TypeError, ValueError):
                st.write("N/A")
        else:
            st.write("N/A")
    with c4:
        with st.expander(description, expanded=False):
            render_investigation(row, index)
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown('<hr class="alert-divider">', unsafe_allow_html=True)


def main():
    st.markdown('<div class="page-kicker">SIEM / REAL-TIME MONITORING</div>', unsafe_allow_html=True)
    hdr_l, hdr_r = st.columns([4.4, 1.1], gap="small", vertical_alignment="center")
    with hdr_l:
        title_svg = icon_svg("alerts", size=26, color="#60A5FA")
        st.markdown(
            f'<div class="page-title-row">{title_svg}<h1>SIEM Live Alerts</h1></div>',
            unsafe_allow_html=True,
        )
    with hdr_r:
        if st.button("Refresh Stream", use_container_width=True, key="alerts_refresh_stream"):
            st.rerun()

    st.markdown(
        '<div class="page-description">Real-time security detections, severity levels, and endpoint events.</div>',
        unsafe_allow_html=True,
    )

    raw_alerts = api.get_alerts(limit=400)
    df = normalize_alerts(raw_alerts)

    if not df.empty:
        sev_vals = df["severity"].dropna()
        k1, k2, k3, k4 = st.columns(4, gap="medium")
        with k1:
            _kpi_card("Streamed Events", str(len(df)))
        with k2:
            _kpi_card("Critical (13+)", str(int((sev_vals >= 13).sum())), variant="crit")
        with k3:
            _kpi_card("High (8–12)", str(int(((sev_vals >= 8) & (sev_vals < 13)).sum())), variant="high")
        with k4:
            _kpi_card("Endpoints Active", str(df["agent_name"].dropna().nunique()), variant="ok")
        st.write("")

    filtered, page_size = apply_filters(df)

    if filtered.empty:
        render_empty_state(
            "Event Stream is Silent",
            "No telemetry records are available from the backend for the current filters.",
        )
        return

    st.write("")
    with st.container(border=True):
        csv = filtered.to_csv(index=False).encode("utf-8")
        exp_col, info_col = st.columns([1.45, 3.55], gap="medium", vertical_alignment="center")
        with exp_col:
            st.download_button(
                "Export CSV",
                icon=":material/download:",
                data=csv,
                file_name="alerts_export.csv",
                mime="text/csv",
                use_container_width=True,
                key="live_alerts_csv_export",
            )
        with info_col:
            st.caption(f"Showing {len(filtered)} matching alert(s)")

        if st.session_state.get("previous_page_size") != page_size:
            st.session_state.page_number = 0
            st.session_state.previous_page_size = page_size

        total_pages = max(1, (len(filtered) + page_size - 1) // page_size)
        st.session_state.page_number = min(st.session_state.page_number, total_pages - 1)

        start_idx = st.session_state.page_number * page_size
        page_df = filtered.iloc[start_idx : start_idx + page_size]

        st.write("")
        h1, h2, h3, h4 = st.columns([2.25, 1.3, 1.25, 5.2], gap="medium")
        h1.markdown('<span class="alert-header">TIMESTAMP</span>', unsafe_allow_html=True)
        h2.markdown('<span class="alert-header">AGENT</span>', unsafe_allow_html=True)
        h3.markdown('<span class="alert-header">SEVERITY</span>', unsafe_allow_html=True)
        h4.markdown('<span class="alert-header">DESCRIPTION</span>', unsafe_allow_html=True)
        st.markdown('<hr class="alert-divider">', unsafe_allow_html=True)

        for index, row in page_df.iterrows():
            render_alert_row(row, index)

        if total_pages > 1:
            p1, p2, p3 = st.columns([2, 2, 2])
            with p1:
                if st.button(
                    "Previous Page",
                    use_container_width=True,
                    disabled=(st.session_state.page_number == 0),
                    key="alerts_prev",
                ):
                    st.session_state.page_number -= 1
                    st.rerun()
            with p2:
                st.markdown(
                    f'<div class="page-info">Page {st.session_state.page_number + 1} of {total_pages}</div>',
                    unsafe_allow_html=True,
                )
            with p3:
                if st.button(
                    "Next Page",
                    use_container_width=True,
                    disabled=(st.session_state.page_number >= total_pages - 1),
                    key="alerts_next",
                ):
                    st.session_state.page_number += 1
                    st.rerun()


if __name__ == "__main__":
    main()