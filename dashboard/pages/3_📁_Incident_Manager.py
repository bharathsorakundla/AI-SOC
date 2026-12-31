import logging
import re

import pandas as pd
import streamlit as st

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import ACCENT_BLUE, BASE_URL, FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav
from utils import (
    render_empty_state,
    render_incident_timeline,
    render_mitre_widget,
    render_risk_gauge,
)

logger = logging.getLogger("SOC-IncidentManager")

st.set_page_config(
    page_title="AI-SOC | Incident Manager",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "incident_manager"

render_sidebar_nav("incidents")
render_user_profile()

api = SOCAPI()

INCIDENT_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:3.2rem 1.8rem 1.25rem 1.8rem!important;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlock']{gap:0.45rem!important;}"
    "section[data-testid='stMain'] h1{"
    "margin:0 0 0.3rem 0!important;font-size:2.0rem!important;line-height:1.15!important;font-weight:750!important;}"
    "section[data-testid='stMain'] hr{margin:0.55rem 0 0.65rem 0!important;border-color:#1e293b!important;}"
    f".page-kicker{{color:{ACCENT_BLUE};font-size:0.72rem;font-weight:700;letter-spacing:0.1em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.25rem 0;line-height:1.35;}"
    ".kpi-card{background:linear-gradient(180deg,rgba(15,23,42,0.96),rgba(10,16,29,0.98));"
    "border:1px solid #1e293b;border-radius:10px;padding:0.78rem 1rem;min-height:76px;"
    "display:flex;flex-direction:column;justify-content:space-between;}"
    ".kpi-label{font-size:0.7rem;color:#94a3b8;font-weight:600;letter-spacing:0.03em;}"
    ".kpi-value-row{display:flex;align-items:center;gap:0.5rem;margin-top:0.2rem;}"
    ".kpi-value{font-size:1.55rem;font-weight:750;color:#f8fafc;line-height:1.05;white-space:nowrap;}"
    ".kpi-badge{font-size:0.64rem;font-weight:600;padding:0.14rem 0.48rem;border-radius:999px;"
    "background:rgba(239,68,68,0.14);color:#fca5a5;border:1px solid rgba(239,68,68,0.3);}"
    ".kpi-dot-live{width:8px;height:8px;border-radius:50%;background:#22c55e;"
    "display:inline-block;margin-right:0.35rem;vertical-align:middle;}"
    ".case-header-bar{display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap;padding:0.15rem 0;}"
    ".case-title{font-size:1.28rem;font-weight:750;color:#f8fafc;letter-spacing:-0.01em;}"
    ".verdict-pill{display:inline-flex;align-items:center;padding:0.2rem 0.62rem;border-radius:999px;"
    "font-size:0.68rem;font-weight:700;letter-spacing:0.05em;}"
    ".verdict-high{background:rgba(239,68,68,0.14);color:#f87171;border:1px solid rgba(239,68,68,0.35);}"
    ".verdict-med{background:rgba(245,158,11,0.14);color:#fbbf24;border:1px solid rgba(245,158,11,0.35);}"
    ".verdict-low{background:rgba(16,185,129,0.14);color:#34d399;border:1px solid rgba(16,185,129,0.35);}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.9)!important;border:1px solid #1e293b!important;"
    "border-radius:10px!important;padding:0.9rem 1.05rem!important;}"
    ".card-head{display:flex;align-items:center;gap:0.45rem;font-size:0.94rem;font-weight:700;"
    "color:#f8fafc;margin-bottom:0.5rem;}"
    ".meta-grid{display:flex;flex-direction:column;gap:0.55rem;}"
    ".meta-row{display:flex;flex-direction:column;gap:0.15rem;padding-bottom:0.45rem;"
    "border-bottom:1px solid #1e293b;}"
    ".meta-row:last-child{border-bottom:none;padding-bottom:0;}"
    ".meta-label{font-size:0.64rem;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#64748b;}"
    ".meta-value{font-size:0.86rem;font-weight:600;color:#f1f5f9;line-height:1.35;overflow-wrap:anywhere;}"
    ".meta-value code{display:inline-block;padding:0.12rem 0.42rem;border-radius:5px;"
    "background:rgba(30,41,59,0.9);color:#93c5fd;font-size:0.82rem;}"
    ".ai-box{background:rgba(15,23,42,0.72);border:1px solid #1e293b;border-radius:8px;"
    "padding:0.68rem 0.85rem;margin-bottom:0.55rem;height:100%;}"
    ".ai-section-title{font-size:0.66rem;font-weight:700;letter-spacing:0.07em;"
    "text-transform:uppercase;color:#60a5fa;margin-bottom:0.28rem;}"
    ".ai-section-body{font-size:0.82rem;line-height:1.48;color:#e2e8f0;}"
    ".ai-footer{display:flex;align-items:center;gap:0.8rem;font-size:0.75rem;color:#94a3b8;"
    "padding-top:0.5rem;border-top:1px solid #1e293b;margin-top:0.35rem;}"
    "button[data-baseweb='tab']{font-size:0.78rem!important;font-weight:600!important;padding:0.4rem 0.85rem!important;}"
    "section[data-testid='stMain'] div.stButton > button,"
    "section[data-testid='stMain'] div.stLinkButton > a{"
    "min-height:2.2rem!important;border-radius:8px!important;font-weight:600!important;font-size:0.8rem!important;}"
    "</style>"
)
st.markdown(INCIDENT_CSS, unsafe_allow_html=True)


def _severity_num(value) -> float:
    num = pd.to_numeric(value, errors="coerce")
    return 0.0 if pd.isna(num) else float(num)


def _verdict_class(level: str) -> str:
    lv = str(level or "").upper()
    if lv in {"CRITICAL", "HIGH"}:
        return "verdict-high"
    if lv in {"MEDIUM", "MODERATE"}:
        return "verdict-med"
    return "verdict-low"


@st.cache_data(ttl=30, show_spinner=False)
def fetch_incident_data():
    try:
        incidents = api.get_incidents() or []
        analysis = api.get_analysis() or []
        alerts = api.get_alerts(limit=400) or []

        analysis_map = {
            a.get("incident_id"): a
            for a in analysis
            if isinstance(a, dict) and a.get("incident_id")
        }

        return {
            "incidents": incidents if isinstance(incidents, list) else [],
            "analysis_map": analysis_map,
            "alerts": alerts if isinstance(alerts, list) else [],
        }
    except Exception as exc:
        logger.error("Failed to fetch incident context: %s", exc, exc_info=True)
        return {"incidents": [], "analysis_map": {}, "alerts": []}


def format_timeline_timestamp(timestamp):
    if not timestamp:
        return "Unknown"
    try:
        parsed = pd.to_datetime(timestamp, errors="coerce", utc=True)
        if pd.isna(parsed):
            return str(timestamp)[:19]
        return parsed.tz_convert("Asia/Kolkata").strftime("%d-%b-%Y %H:%M:%S")
    except Exception:
        return str(timestamp)[:19]


def _render_kpi_card(label: str, value: str, badge: str | None = None, live_dot: bool = False):
    badge_html = f'<span class="kpi-badge">{badge}</span>' if badge else ""
    dot_html = '<span class="kpi-dot-live"></span>' if live_dot else ""
    st.markdown(
        f'<div class="kpi-card">'
        f'<div class="kpi-label">{label}</div>'
        f'<div class="kpi-value-row">'
        f'<span class="kpi-value">{dot_html}{value}</span>'
        f"{badge_html}"
        f"</div>"
        f"</div>",
        unsafe_allow_html=True,
    )


def _split_ai_sections(ai_text: str) -> list[tuple[str, str]]:
    if not ai_text:
        return []
    pattern = re.compile(
        r"(?:^|\n)\s*(?:\*\*|#+\s*)?(EXECUTIVE SUMMARY|TECHNICAL SUMMARY|THREAT LEVEL|CONFIDENCE|"
        r"MITRE EXPLANATION|ROOT CAUSE|RECOMMENDED ACTIONS|CONTAINMENT|REMEDIATION|"
        r"DETECTION IMPROVEMENTS|SOC NOTES)(?:\*\*)?:?\s*",
        re.IGNORECASE,
    )
    matches = list(pattern.finditer(ai_text))
    if len(matches) < 2:
        return [("ANALYSIS", ai_text.strip())]

    sections = []
    for idx, match in enumerate(matches):
        heading = match.group(1).upper()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(ai_text)
        body = ai_text[start:end].strip(" *-\n")
        if body:
            sections.append((heading, body))
    return sections


def _render_ai_box(heading: str, body: str):
    safe_body = "<br>".join(line.strip() for line in body.splitlines() if line.strip())
    st.markdown(
        f'<div class="ai-box">'
        f'<div class="ai-section-title">{heading}</div>'
        f'<div class="ai-section-body">{safe_body}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_summary_header(incidents: list):
    st.markdown('<div class="page-kicker">CASE MANAGEMENT / FORENSICS</div>', unsafe_allow_html=True)
    title_svg = icon_svg("incidents", size=24, color="#60A5FA")
    st.markdown(
        f'<div style="display:flex;align-items:center;gap:0.65rem;margin-bottom:0.45rem;">'
        f'{title_svg}<h1 style="margin:0!important;">Incident Manager</h1></div>',
        unsafe_allow_html=True,
    )

    total = len(incidents)
    severities = [_severity_num(inc.get("severity")) for inc in incidents]
    critical = sum(1 for s in severities if s >= 13)
    avg_severity = round(sum(severities) / total, 1) if total > 0 else 0.0

    m1, m2, m3, m4 = st.columns(4, gap="medium")
    with m1:
        _render_kpi_card("Active Investigations", str(total))
    with m2:
        _render_kpi_card("Critical Escalations", str(critical), badge=f"+{critical} High Priority")
    with m3:
        _render_kpi_card("Avg Severity", f"{avg_severity:.1f}")
    with m4:
        _render_kpi_card("Status", "Operational", live_dot=True)


def main():
    with st.spinner("Fetching case files..."):
        data = fetch_incident_data()

    incidents = data["incidents"]
    analysis_map = data["analysis_map"]
    all_alerts = data["alerts"]

    render_summary_header(incidents)

    if not incidents:
        render_empty_state(
            "No security incidents found",
            "Once the correlation engine groups alerts, cases will appear here.",
        )
        return

    with st.container(border=True):
        nav_col1, nav_col2 = st.columns([1.2, 2.8], gap="medium", vertical_alignment="center")
        with nav_col1:
            search_q = st.text_input(
                "Find Incident",
                placeholder="ID, host, or severity...",
                key="incident_search_q",
            )
        with nav_col2:
            filtered_inc = incidents
            if search_q:
                q = search_q.lower().strip()
                filtered_inc = [
                    inc
                    for inc in incidents
                    if q in str(inc.get("incident_id") or inc.get("id") or "").lower()
                    or q in str(inc.get("agent_name") or "").lower()
                    or q in f"sev {inc.get('severity', '')}".lower()
                ]

            if not filtered_inc:
                st.warning("No incidents match the current filter.")
                return

            incident_lookup = {}
            incident_ids = []
            for inc in filtered_inc:
                inc_id = inc.get("incident_id") or inc.get("id")
                if not inc_id:
                    continue
                inc_id = str(inc_id)
                incident_lookup[inc_id] = inc
                incident_ids.append(inc_id)

            def format_incident_option(inc_id):
                inc = incident_lookup.get(inc_id, {})
                return (
                    f"{inc_id} | {inc.get('agent_name') or 'Unknown'} "
                    f"| Sev {inc.get('severity', 'N/A')}"
                )

            preferred = st.session_state.get("selected_incident_id") or st.session_state.get("active_incident_id")
            default_idx = incident_ids.index(str(preferred)) if str(preferred) in incident_ids else 0

            selected_incident_id = st.selectbox(
                "Select Target Case",
                options=incident_ids,
                index=default_idx,
                format_func=format_incident_option,
                key="incident_selector",
            )
            st.session_state.selected_incident_id = selected_incident_id

    active_inc = incident_lookup.get(selected_incident_id, {})
    active_sid = active_inc.get("incident_id") or active_inc.get("id")
    active_alerts = [a for a in all_alerts if a.get("incident_sid") == active_sid]

    report = analysis_map.get(active_sid)
    verdict_badge = ""
    if report:
        threat_level = str(report.get("threat_level") or "Unknown").upper()
        v_cls = _verdict_class(threat_level)
        verdict_badge = f'<span class="verdict-pill {v_cls}">OLLAMA VERDICT: {threat_level}</span>'

    st.markdown("---")
    hdr_left, hdr_right = st.columns([1.65, 2.35], gap="medium", vertical_alignment="center")
    with hdr_left:
        st.markdown(
            f'<div class="case-header-bar"><span class="case-title">Technical Case: {active_sid}</span>{verdict_badge}</div>',
            unsafe_allow_html=True,
        )
    with hdr_right:
        col_act1, col_act2, col_act3 = st.columns(3, gap="small")
        with col_act1:
            if st.button("Copilot", use_container_width=True, type="primary"):
                st.session_state.active_incident_id = active_sid
                st.switch_page("pages/4_🤖_SOC_Copilot.py")
        with col_act2:
            if st.button("Report Info", use_container_width=True):
                st.toast("Report generation is handled automatically by the backend pipeline.")
        with col_act3:
            st.button("Resolve", use_container_width=True, disabled=True, help="Available in Version 3")

    t_assess, t_time, t_ttp, t_docs = st.tabs(
        [
            "Technical Assessment",
            "Attack Timeline",
            "MITRE & IOCs",
            "Artifacts",
        ]
    )

    with t_assess:
        c1, c2 = st.columns([0.95, 2.55], gap="medium")
        with c1:
            with st.container(border=True):
                sev_lvl = _severity_num(active_inc.get("severity"))
                risk_score = min(int(sev_lvl * 6.6), 100)
                render_risk_gauge(risk_score, "Incident Risk", key="incident_risk_gauge")

            with st.container(border=True):
                host_svg = icon_svg("agents", size=15, color="#60A5FA")
                st.markdown(f'<div class="card-head">{host_svg}<span>Host Context</span></div>', unsafe_allow_html=True)
                agent_name = str(active_inc.get("agent_name") or "N/A")
                incident_value = str(active_inc.get("incident_id") or active_inc.get("id") or "N/A")
                start_ts = format_timeline_timestamp(active_inc.get("start_time"))

                st.markdown(
                    f'<div class="meta-grid">'
                    f'<div class="meta-row"><span class="meta-label">Agent</span><span class="meta-value">{agent_name}</span></div>'
                    f'<div class="meta-row"><span class="meta-label">Incident ID</span><span class="meta-value"><code>{incident_value}</code></span></div>'
                    f'<div class="meta-row"><span class="meta-label">Timestamp</span><span class="meta-value">{start_ts}</span></div>'
                    f"</div>",
                    unsafe_allow_html=True,
                )

        with c2:
            with st.container(border=True):
                ai_svg = icon_svg("copilot", size=16, color="#60A5FA")
                head_right = verdict_badge if report else ""
                st.markdown(
                    f'<div class="card-head" style="justify-content:space-between;">'
                    f'<span style="display:inline-flex;align-items:center;gap:0.45rem;">{ai_svg}<span>AI Summary</span></span>'
                    f"{head_right}</div>",
                    unsafe_allow_html=True,
                )

                if report:
                    ai_response = report.get("ai_response") or ""
                    sections = _split_ai_sections(ai_response)

                    if not sections:
                        st.info("No AI summary available.")
                    elif len(sections) == 1 and sections[0][0] == "ANALYSIS":
                        st.markdown(ai_response)
                    else:
                        full_width_keys = {"EXECUTIVE SUMMARY", "TECHNICAL SUMMARY"}
                        paired = []
                        for heading, body in sections:
                            if heading in full_width_keys:
                                _render_ai_box(heading, body)
                            else:
                                paired.append((heading, body))

                        for i in range(0, len(paired), 2):
                            g1, g2 = st.columns(2, gap="small")
                            with g1:
                                h, b = paired[i]
                                _render_ai_box(h, b)
                            if i + 1 < len(paired):
                                with g2:
                                    h, b = paired[i + 1]
                                    _render_ai_box(h, b)

                    st.markdown(
                        f'<div class="ai-footer">'
                        f'<span>Confidence: <b style="color:#e2e8f0;">{report.get("confidence_score", "N/A")}</b></span>'
                        f'<span>Model: <b style="color:#e2e8f0;">{report.get("model_name", "Unknown")}</b></span>'
                        f"</div>",
                        unsafe_allow_html=True,
                    )
                else:
                    st.info("No AI technical assessment has been generated yet.")

    with t_time:
        with st.container(border=True):
            time_svg = icon_svg("timeline", size=16, color="#60A5FA")
            st.markdown(f'<div class="card-head">{time_svg}<span>Chronological Event Chain</span></div>', unsafe_allow_html=True)
            if active_alerts:
                timeline_events = [
                    {
                        "timestamp": format_timeline_timestamp(a.get("timestamp") or a.get("created_at")),
                        "action": a.get("description", "Unknown Alert"),
                        "details": f"Rule: {a.get('rule_id', 'N/A')} | Severity: {a.get('severity', 'N/A')}",
                    }
                    for a in active_alerts[:15]
                ]
                render_incident_timeline(timeline_events)
            else:
                st.markdown(f"**Incident Discovery:** {format_timeline_timestamp(active_inc.get('start_time'))}")
                st.markdown(f"**Last Activity:** {format_timeline_timestamp(active_inc.get('end_time'))}")
                st.info("Direct alert telemetry is available in the Security Monitor.")

    with t_ttp:
        col_m1, col_m2 = st.columns(2, gap="medium")
        with col_m1:
            with st.container(border=True):
                mitre_svg = icon_svg("mitre", size=16, color="#60A5FA")
                st.markdown(f'<div class="card-head">{mitre_svg}<span>MITRE TTPs</span></div>', unsafe_allow_html=True)
                mitre_ids = sorted(
                    {
                        mitre_id
                        for a in active_alerts
                        for mitre_id in (a.get("mitre_ids") or [])
                        if mitre_id
                    }
                )
                if mitre_ids:
                    render_mitre_widget(mitre_ids)
                else:
                    st.warning("No MITRE techniques mapped for this case.")

        with col_m2:
            with st.container(border=True):
                intel_svg = icon_svg("intel", size=16, color="#60A5FA")
                st.markdown(f'<div class="card-head">{intel_svg}<span>Evidence Indicators</span></div>', unsafe_allow_html=True)
                ioc_data = {}
                for key, field in [
                    ("ips", "ioc_ips"),
                    ("hashes", "ioc_hashes"),
                    ("domains", "ioc_domains"),
                    ("users", "ioc_users"),
                ]:
                    vals = sorted({v for a in active_alerts for v in (a.get(field) or []) if v})
                    if vals:
                        ioc_data[key] = vals
                if ioc_data:
                    st.json(ioc_data)
                else:
                    st.info("No network or file-based IOCs correlated.")

    with t_docs:
        with st.container(border=True):
            docs_svg = icon_svg("reports", size=16, color="#60A5FA")
            st.markdown(f'<div class="card-head">{docs_svg}<span>Incident Documentation</span></div>', unsafe_allow_html=True)
            try:
                reports = api.get_reports() or []
            except Exception as exc:
                logger.error("Failed to retrieve reports: %s", exc, exc_info=True)
                reports = []

            active_incident_uuid = active_inc.get("id")
            incident_reports = [
                r
                for r in reports
                if active_incident_uuid and str(r.get("incident_id", "")) == str(active_incident_uuid)
            ]

            if not incident_reports:
                st.info("No report has been generated for this incident yet.")
            else:
                h1, h2, h3, h4 = st.columns([4.6, 1.8, 1.8, 1.8], gap="small")
                h1.markdown("**REPORT**")
                h2.markdown("**MARKDOWN**")
                h3.markdown("**PDF**")
                h4.markdown("**JSON**")
                st.divider()

                for report_item in incident_reports:
                    report_number = report_item.get("report_number", "Unknown Report")
                    report_id = str(report_item.get("id") or "")
                    c1, c2, c3, c4 = st.columns([4.6, 1.8, 1.8, 1.8], gap="small")
                    with c1:
                        st.markdown(f"{docs_svg} **{report_number}**", unsafe_allow_html=True)
                    for col, fmt, mime in [
                        (c2, "md", "text/markdown"),
                        (c3, "pdf", "application/pdf"),
                        (c4, "json", "application/json"),
                    ]:
                        with col:
                            if not report_id:
                                st.button(
                                    fmt.upper(),
                                    disabled=True,
                                    use_container_width=True,
                                    key=f"na_{fmt}_{report_number}",
                                )
                                continue
                            cache_key = f"rep_bytes_{report_id}_{fmt}"
                            if st.button(
                                f"Load {fmt.upper()}",
                                key=f"load_{report_id}_{fmt}",
                                use_container_width=True,
                            ):
                                st.session_state[cache_key] = api.download_report(report_id, fmt)
                            blob = st.session_state.get(cache_key)
                            if blob:
                                st.download_button(
                                    f"Save {fmt.upper()}",
                                    data=blob,
                                    file_name=f"{report_number}.{fmt}",
                                    mime=mime,
                                    key=f"save_{report_id}_{fmt}",
                                    use_container_width=True,
                                )
                st.caption(f"Artifacts are fetched via authenticated API client.")


if __name__ == "__main__":
    main()