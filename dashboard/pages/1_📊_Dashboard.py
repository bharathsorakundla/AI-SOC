import ast
import logging
import time
from streamlit_autorefresh import st_autorefresh
import pandas as pd
import plotly.express as px
import streamlit as st

PAGE_START = time.perf_counter()

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav
from utils import (
    render_empty_state,
    render_kpi_card,
    render_live_sync_indicator,
)

logger = logging.getLogger("SOC-Dashboard")

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(
    page_title="AI-SOC | Global Dashboard",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "dashboard"

render_sidebar_nav("dashboard")
render_user_profile()

api = SOCAPI()

# =============================================================================
# DASHBOARD STYLING
# =============================================================================

DASHBOARD_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:2.95rem 1.9rem 0.95rem 1.9rem!important;}"
    "div[data-testid='stVerticalBlock']{gap:0.4rem!important;}"
    "h1{margin:0!important;font-size:2.1rem!important;line-height:1.15!important;"
    "font-weight:750!important;letter-spacing:-0.02em!important;color:#f8fafc!important;}"
    "h3{margin:0 0 0.25rem 0!important;font-size:1.05rem!important;}"
    ".dashboard-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.3rem 0;line-height:1.3;}"
    ".dashboard-title-row{display:flex;align-items:center;gap:0.65rem;margin:0 0 0.2rem 0;}"
    ".dashboard-subtitle{color:#94a3b8;font-size:0.88rem;margin:0 0 0.55rem 0;line-height:1.4;}"
    ".dashboard-section{color:#60a5fa;font-size:0.7rem;font-weight:700;letter-spacing:0.11em;"
    "text-transform:uppercase;margin-top:0.75rem;margin-bottom:0.35rem;}"
    ".dash-subhead{display:flex;align-items:center;gap:0.45rem;color:#f8fafc;"
    "font-size:0.98rem;font-weight:700;margin-bottom:0.45rem;}"
    "div[data-testid='stMetric']{background:#111827;border:1px solid #223047;"
    "border-radius:10px;padding:12px 14px;}"
    "div[data-testid='stMetricLabel']{font-size:0.7rem;color:#94a3b8;}"
    "div[data-testid='stMetricValue']{font-size:1.85rem;line-height:1.1;color:#f8fafc;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:0.85rem 1.05rem!important;}"
    ".js-plotly-plot{margin-top:-0.05rem;}"
    ".health-row{display:flex;justify-content:space-between;align-items:center;"
    "padding:7px 0;border-bottom:1px solid #1e293b;font-size:0.83rem;}"
    ".health-row:last-child{border-bottom:none;}"
    ".health-label{color:#cbd5e1;font-weight:600;}"
    ".health-badge{display:inline-flex;align-items:center;gap:0.38rem;font-size:0.72rem;font-weight:700;}"
    ".dot-ok{width:7px;height:7px;border-radius:50%;background:#22c55e;display:inline-block;}"
    ".dot-warn{width:7px;height:7px;border-radius:50%;background:#f59e0b;display:inline-block;}"
    ".dot-err{width:7px;height:7px;border-radius:50%;background:#ef4444;display:inline-block;}"
    "</style>"
)

st.markdown(DASHBOARD_CSS, unsafe_allow_html=True)

# =============================================================================
# REAL-TIME HEARTBEAT
# =============================================================================

refresh_rate = st.session_state.get("refresh_interval", 300000)
if refresh_rate and refresh_rate > 0:
    st_autorefresh(interval=refresh_rate, key="global_dash_refresh")

# =============================================================================
# DATA AGGREGATION
# =============================================================================

def fetch_dashboard_telemetry():
    """Retrieve dashboard telemetry exclusively from the FastAPI backend."""
    try:
        alerts = api.get_alerts(limit=1000)
        incidents = api.get_incidents()
        analysis = api.get_analysis()
        health = api.get_health()
        metrics = api.get_metrics()

        return {
            "alerts": pd.DataFrame(alerts) if alerts else pd.DataFrame(),
            "incidents": pd.DataFrame(incidents) if incidents else pd.DataFrame(),
            "analysis": analysis if isinstance(analysis, list) else [],
            "health": health if isinstance(health, dict) else {},
            "metrics": metrics if isinstance(metrics, dict) else {},
        }
    except Exception:
        logger.exception("Failed to aggregate dashboard telemetry")
        return None


def find_severity_column(df):
    if "severity" in df.columns:
        return "severity"
    if "level" in df.columns:
        return "level"
    return None


def get_critical_count(df):
    if df.empty:
        return 0
    severity_col = find_severity_column(df)
    if not severity_col:
        return 0

    values = df[severity_col]
    numeric_values = pd.to_numeric(values, errors="coerce")
    numeric_mask = numeric_values.notna() & (numeric_values >= 13)
    text_mask = values.astype(str).str.strip().str.lower().isin(["critical", "crit"])
    return int((numeric_mask | text_mask).sum())


def calculate_global_risk_score(df_alerts):
    if df_alerts.empty:
        return None
    severity_col = find_severity_column(df_alerts)
    if not severity_col:
        return None

    severity_values = pd.to_numeric(df_alerts[severity_col], errors="coerce").dropna()
    if severity_values.empty:
        return None

    score = (float(severity_values.mean()) / 15.0) * 100.0
    return max(0.0, min(score, 100.0))


def build_tactical_exposure(df_alerts):
    if df_alerts.empty or "mitre_tactics" not in df_alerts.columns:
        return pd.DataFrame()

    tactic_values = []
    for value in df_alerts["mitre_tactics"].dropna():
        if isinstance(value, list):
            tactic_values.extend(value)
            continue
        if not isinstance(value, str):
            continue
        value = value.strip()
        if not value:
            continue
        if value.startswith("[") and value.endswith("]"):
            try:
                parsed = ast.literal_eval(value)
                if isinstance(parsed, list):
                    tactic_values.extend(parsed)
                elif parsed:
                    tactic_values.append(str(parsed))
                continue
            except (ValueError, SyntaxError):
                pass
        if "," in value:
            tactic_values.extend(item.strip() for item in value.split(",") if item.strip())
        else:
            tactic_values.append(value)

    if not tactic_values:
        return pd.DataFrame()

    tactical_df = pd.DataFrame({"tactic": [str(v).strip() for v in tactic_values]})
    tactical_df = tactical_df[tactical_df["tactic"] != ""]
    if tactical_df.empty:
        return pd.DataFrame()

    return (
        tactical_df.groupby("tactic")
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=True)
    )


def get_health_badge(status_val):
    if status_val is None:
        return "UNKNOWN", "dot-warn", "#f59e0b"
    normalized = str(status_val).strip().lower()
    if normalized in ["online", "connected", "ready"]:
        return "ONLINE", "dot-ok", "#22c55e"
    if normalized in ["offline", "disconnected", "error", "failed"]:
        return "OFFLINE", "dot-err", "#ef4444"
    return str(status_val).upper(), "dot-warn", "#f59e0b"


def render_health_row(label, status_val):
    display_status, dot_cls, color = get_health_badge(status_val)
    st.markdown(
        f'<div class="health-row">'
        f'<span class="health-label">{label}</span>'
        f'<span class="health-badge" style="color:{color};">'
        f'<span class="{dot_cls}"></span>{display_status}'
        f"</span></div>",
        unsafe_allow_html=True,
    )


def _subhead(icon_key: str, title: str):
    svg = icon_svg(icon_key, size=16, color="#60A5FA")
    st.markdown(f'<div class="dash-subhead">{svg}<span>{title}</span></div>', unsafe_allow_html=True)


CHART_BLUE = "#3b82f6"

SEVERITY_COLORS = {
    "3": "#22c55e",
    "4": "#22c55e",
    "5": "#22c55e",
    "6": "#f59e0b",
    "7": "#f59e0b",
    "8": "#ef4444",
    "9": "#ef4444",
    "10": "#ef4444",
    "11": "#ef4444",
    "12": "#ef4444",
    "13": "#ef4444",
    "14": "#ef4444",
    "15": "#ef4444",
}

# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():
    st.markdown('<div class="dashboard-kicker">CONSOLE / GLOBAL OVERVIEW</div>', unsafe_allow_html=True)
    hdr_l, hdr_r = st.columns([4.4, 1.1], gap="small", vertical_alignment="center")
    with hdr_l:
        title_svg = icon_svg("dashboard", size=26, color="#60A5FA")
        st.markdown(
            f'<div class="dashboard-title-row">{title_svg}<h1>Command Center Dashboard</h1></div>',
            unsafe_allow_html=True,
        )
    with hdr_r:
        if st.button("Refresh Telemetry", use_container_width=True, key="dash_manual_refresh"):
            st.rerun()

    st.markdown(
        '<div class="dashboard-subtitle">Unified SOC telemetry, alert trends, MITRE exposure, and infrastructure health.</div>',
        unsafe_allow_html=True,
    )
    render_live_sync_indicator()

    data = fetch_dashboard_telemetry()
    if data is None:
        st.error("Critical Error: Unable to reach the SOC API Core.")
        return

    df_alerts = data["alerts"]
    df_incidents = data["incidents"]
    analysis = data["analysis"]
    health = data["health"]
    metrics = data["metrics"]

    st.markdown('<div class="dashboard-section">SOC OPERATIONS SNAPSHOT</div>', unsafe_allow_html=True)

    kpi_col1, kpi_col2, kpi_col3, kpi_col4 = st.columns(4, gap="medium")

    with kpi_col1:
        critical_count = get_critical_count(df_alerts)
        render_kpi_card(
            "Critical Threats",
            critical_count,
            delta="Critical severity detected" if critical_count > 0 else "No critical threats",
            icon="shield",
            is_critical=(critical_count > 0),
        )

    with kpi_col2:
        incident_count = len(df_incidents)
        render_kpi_card(
            "Open Incidents",
            incident_count,
            delta="Loaded incident records" if incident_count > 0 else "No incident records",
            icon="incidents",
        )

    with kpi_col3:
        analysis_count = len(analysis)
        ollama_status = str(health.get("ollama", "")).strip().lower()
        if ollama_status in ["online", "connected", "ready"]:
            ai_status = "Ollama backend online"
        elif ollama_status:
            ai_status = f"Ollama: {ollama_status.upper()}"
        else:
            ai_status = "Ollama status unavailable"

        render_kpi_card(
            "AI Analyses",
            analysis_count,
            delta=ai_status,
            icon="copilot",
        )

    with kpi_col4:
        reports_count = metrics.get("reports", 0)
        render_kpi_card(
            "Reports",
            reports_count,
            delta="Generated incident reports" if reports_count > 0 else "No reports generated",
            icon="reports",
        )

    st.markdown('<div class="dashboard-section">ALERT ANALYTICS</div>', unsafe_allow_html=True)

    viz_col1, viz_col2 = st.columns([2.05, 1], gap="medium")

    with viz_col1:
        with st.container(border=True):
            _subhead("dashboard", "Alert Volume Trend")

            if not df_alerts.empty and "created_at" in df_alerts.columns:
                trend_source = df_alerts.copy()
                trend_source["created_at"] = pd.to_datetime(trend_source["created_at"], errors="coerce")
                trend_source = trend_source.dropna(subset=["created_at"])

                if not trend_source.empty:
                    trend_df = (
                        trend_source.resample("h", on="created_at")
                        .size()
                        .reset_index(name="count")
                    )
                    if not trend_df.empty:
                        fig = px.area(
                            trend_df,
                            x="created_at",
                            y="count",
                            color_discrete_sequence=[CHART_BLUE],
                            template="plotly_dark",
                        )
                        fig.update_traces(line_width=2, fill="tozeroy")
                        fig.update_layout(
                            xaxis_title=None,
                            yaxis_title="Events",
                            paper_bgcolor="rgba(0,0,0,0)",
                            plot_bgcolor="rgba(0,0,0,0)",
                            height=240,
                            margin=dict(l=0, r=0, t=8, b=0),
                            font=dict(color="#cbd5e1"),
                        )
                        fig.update_xaxes(gridcolor="#1e293b", zerolinecolor="#1e293b")
                        fig.update_yaxes(gridcolor="#1e293b", zerolinecolor="#1e293b")
                        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
                    else:
                        render_empty_state("No alert trend data available")
                else:
                    render_empty_state("No valid alert timestamps available")
            else:
                render_empty_state("No alert trend data available")

    with viz_col2:
        with st.container(border=True):
            _subhead("alerts", "Severity Breakdown")
            severity_col = find_severity_column(df_alerts)

            if not df_alerts.empty and severity_col:
                severity_values = pd.to_numeric(df_alerts[severity_col], errors="coerce")
                pie_df = (
                    pd.DataFrame({"severity": severity_values})
                    .dropna()
                    .groupby("severity")
                    .size()
                    .reset_index(name="count")
                )
                if not pie_df.empty:
                    pie_df["severity"] = pie_df["severity"].astype(int).astype(str)
                    colors = [SEVERITY_COLORS.get(s, "#3b82f6") for s in pie_df["severity"]]
                    fig_pie = px.pie(
                        pie_df,
                        names="severity",
                        values="count",
                        hole=0.60,
                        template="plotly_dark",
                    )
                    fig_pie.update_traces(
                        marker=dict(colors=colors, line=dict(color="#0f172a", width=2)),
                        textinfo="percent",
                        hovertemplate="Severity %{label}<br>Alerts: %{value}<br>%{percent}<extra></extra>",
                    )
                    fig_pie.update_layout(
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                        height=240,
                        margin=dict(l=0, r=0, t=0, b=0),
                        legend=dict(font=dict(color="#cbd5e1")),
                    )
                    st.plotly_chart(fig_pie, use_container_width=True, config={"displayModeBar": False})
                else:
                    render_empty_state("No valid severity data available")
            else:
                render_empty_state("No severity data available")

    st.markdown('<div class="dashboard-section">SECURITY POSTURE</div>', unsafe_allow_html=True)

    posture_col1, posture_col2, posture_col3 = st.columns([1.0, 1.2, 1.0], gap="medium")

    with posture_col1:
        with st.container(border=True):
            _subhead("shield", "Global Risk Score")
            risk_score = calculate_global_risk_score(df_alerts)
            if risk_score is not None:
                st.metric("Derived Risk Score", f"{risk_score:.1f} / 100")
                st.caption("Based on actual Wazuh alert severity.")
                st.caption("Dashboard-derived metric; not external threat intelligence.")
            else:
                render_empty_state("No alert severity data available")

    with posture_col2:
        with st.container(border=True):
            _subhead("mitre", "Tactical Exposure")
            tactical_df = build_tactical_exposure(df_alerts)
            if not tactical_df.empty:
                fig_bar = px.bar(
                    tactical_df,
                    x="count",
                    y="tactic",
                    orientation="h",
                    color="count",
                    color_continuous_scale=["#1e3a8a", "#3b82f6", "#60a5fa"],
                    template="plotly_dark",
                )
                fig_bar.update_layout(
                    xaxis_title=None,
                    yaxis_title=None,
                    height=225,
                    showlegend=False,
                    coloraxis_showscale=False,
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    margin=dict(l=0, r=0, t=4, b=0),
                    font=dict(color="#cbd5e1"),
                )
                fig_bar.update_xaxes(gridcolor="#1e293b", zerolinecolor="#1e293b")
                st.plotly_chart(fig_bar, use_container_width=True, config={"displayModeBar": False})
            else:
                render_empty_state("No MITRE tactic data available")

    with posture_col3:
        with st.container(border=True):
            _subhead("agents", "Infrastructure Health")
            if not health:
                render_empty_state("Infrastructure health unavailable")
            else:
                render_health_row("API Gateway", health.get("status"))
                render_health_row("SQLite Database", health.get("database"))
                render_health_row("Wazuh Manager", health.get("wazuh"))
                render_health_row("Windows Agent", health.get("windows_agent"))
                render_health_row("Ubuntu Agent", health.get("ubuntu_agent"))
                render_health_row("Ollama LLM", health.get("ollama"))


if __name__ == "__main__":
    main()
  