import logging
import time

import pandas as pd
import plotly.express as px
import streamlit as st

PAGE_START = time.perf_counter()

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav
from utils import render_empty_state, render_kpi_card

logger = logging.getLogger("SOC-MITRE")

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(
    page_title="AI-SOC | MITRE ATT&CK",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "mitre"

render_sidebar_nav("mitre")
render_user_profile()

api = SOCAPI()

MITRE_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:3.2rem 1.95rem 1.25rem 1.95rem!important;}"
    "section[data-testid='stMain'] h1{"
    "margin:0!important;font-size:2.1rem!important;font-weight:750!important;"
    "letter-spacing:-0.02em!important;color:#f8fafc!important;line-height:1.15!important;}"
    ".mitre-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.35rem 0;line-height:1.3;}"
    ".mitre-title-row{display:flex;align-items:center;gap:0.7rem;margin:0 0 0.35rem 0;}"
    ".mitre-subtitle{color:#94a3b8;font-size:0.9rem;margin:0 0 0.9rem 0;line-height:1.45;}"
    ".mitre-subhead{display:flex;align-items:center;gap:0.45rem;font-size:1.02rem;"
    "font-weight:700;color:#f8fafc;margin-bottom:0.55rem;}"
    ".mitre-label{display:inline-flex;align-items:center;gap:0.35rem;font-size:0.78rem;"
    "font-weight:600;color:#cbd5e1;margin-bottom:0.3rem;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:0.95rem 1.1rem!important;}"
    ".ttp-list{max-height:420px;overflow-y:auto;padding-right:0.2rem;}"
    ".ttp-card{background:linear-gradient(180deg,rgba(15,23,42,0.95),rgba(11,18,32,0.98));"
    "border:1px solid #1e293b;border-left:3px solid #3b82f6;border-radius:9px;"
    "padding:0.65rem 0.82rem;margin-bottom:0.48rem;}"
    ".ttp-title{font-weight:700;color:#f8fafc;font-size:0.86rem;}"
    ".ttp-id{font-size:0.72rem;color:#60a5fa;font-family:JetBrains Mono,Consolas,monospace;"
    "background:rgba(30,58,138,0.35);padding:0.12rem 0.45rem;border-radius:999px;}"
    ".ttp-tactic{margin:0.28rem 0 0 0;font-size:0.7rem;font-weight:600;"
    "letter-spacing:0.06em;color:#94a3b8;}"
    "</style>"
)
st.markdown(MITRE_CSS, unsafe_allow_html=True)

# =============================================================================
# DATA LOGIC: MITRE CONTEXT AGGREGATION
# =============================================================================

@st.cache_data(ttl=60)
def load_mitre_context():
    """Retrieve alert telemetry and extract flattened MITRE ATT&CK mappings."""
    try:
        alerts = api.get_alerts(limit=1000)
        if not alerts:
            return pd.DataFrame()

        mitre_rows = []
        for a in alerts:
            ids = a.get("mitre_ids") or []
            techniques = a.get("mitre_techniques") or []
            tactics = a.get("mitre_tactics") or []

            tag_count = max(len(ids), len(techniques), len(tactics))
            for i in range(tag_count):
                mitre_rows.append(
                    {
                        "mitre_id": ids[i] if i < len(ids) else "N/A",
                        "technique": techniques[i] if i < len(techniques) else "Unknown",
                        "tactic": tactics[i] if i < len(tactics) else "Unknown",
                        "severity": a.get("severity", 0),
                        "created_at": a.get("created_at"),
                        "agent": a.get("agent_name", "Unknown"),
                    }
                )

        return pd.DataFrame(mitre_rows)
    except Exception as e:
        logger.error(f"Failed to aggregate MITRE telemetry: {e}")
        return pd.DataFrame()


def _subhead(icon_key: str, title: str):
    svg = icon_svg(icon_key, size=16, color="#60A5FA")
    st.markdown(f'<div class="mitre-subhead">{svg}<span>{title}</span></div>', unsafe_allow_html=True)

# =============================================================================
# UI COMPONENTS: MITRE ANALYTICS
# =============================================================================

def render_mitre_metrics(df: pd.DataFrame):
    """Renders the framework-level KPI summary."""
    st.markdown(
        '<div class="mitre-kicker">ADVERSARY TTPs / FRAMEWORK COVERAGE</div>',
        unsafe_allow_html=True,
    )
    title_svg = icon_svg("mitre", size=26, color="#60A5FA")
    st.markdown(
        f'<div class="mitre-title-row">{title_svg}<h1>MITRE Command Center</h1></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="mitre-subtitle">Observed tactics, technique exposure, and kill-chain progression across Wazuh telemetry.</div>',
        unsafe_allow_html=True,
    )

    if df.empty:
        return

    m1, m2, m3, m4 = st.columns(4, gap="medium")
    with m1:
        render_kpi_card("Observed Techniques", df["mitre_id"].nunique(), icon="mitre")
    with m2:
        top_tactic = df["tactic"].mode()[0] if not df.empty else "N/A"
        render_kpi_card("Primary Tactic", top_tactic, icon="shield")
    with m3:
        crit_mitre = int((pd.to_numeric(df["severity"], errors="coerce").fillna(0) >= 13).sum())
        render_kpi_card(
            "Critical Techniques",
            crit_mitre,
            delta="High Impact TTPs",
            icon="alerts",
            is_critical=(crit_mitre > 0),
        )
    with m4:
        render_kpi_card("Matrix Version", "14.1 Enterprise", icon="dashboard")


def render_killchain_timeline(df: pd.DataFrame):
    """Visualizes the progression of tactics over time."""
    with st.container(border=True):
        _subhead("timeline", "Tactical Kill-Chain Progression")

        if not df.empty:
            plot_df = df.copy()
            plot_df["created_at"] = pd.to_datetime(plot_df["created_at"], errors="coerce")
            plot_df = plot_df.dropna(subset=["created_at"]).sort_values("created_at")

            if not plot_df.empty:
                fig = px.scatter(
                    plot_df,
                    x="created_at",
                    y="tactic",
                    color="severity",
                    size="severity",
                    hover_name="technique",
                    color_continuous_scale="Reds",
                    template="plotly_dark",
                )
                fig.update_layout(
                    height=300,
                    margin=dict(l=0, r=0, t=10, b=0),
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    xaxis_title=None,
                    yaxis_title=None,
                    yaxis={"categoryorder": "total ascending"},
                )
                st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
            else:
                render_empty_state("No valid TTP timestamps available")
        else:
            render_empty_state("No TTP timeline data available")

# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():
    df = load_mitre_context()
    render_mitre_metrics(df)

    if df.empty:
        render_empty_state(
            "No MITRE techniques mapped",
            "Ensure Wazuh rules contain valid MITRE ID tags to populate this matrix.",
        )
        return

    st.write("")
    render_killchain_timeline(df)

    st.write("")
    col_heat, col_list = st.columns([2.05, 1], gap="medium")

    with col_heat:
        with st.container(border=True):
            _subhead("dashboard", "Technique Exposure Heatmap")

            heat_df = df.groupby(["tactic", "technique", "mitre_id"]).size().reset_index(name="count")
            fig_heat = px.treemap(
                heat_df,
                path=[px.Constant("Matrix"), "tactic", "technique"],
                values="count",
                color="count",
                color_continuous_scale="Blues",
                template="plotly_dark",
            )
            fig_heat.update_layout(
                margin=dict(t=30, l=5, r=5, b=5),
                height=445,
                paper_bgcolor="rgba(0,0,0,0)",
            )
            st.plotly_chart(fig_heat, use_container_width=True, config={"displayModeBar": False})

    with col_list:
        with st.container(border=True):
            _subhead("search", "Technique Intelligence")

            tech_summary = (
                df.groupby("mitre_id")
                .agg({"technique": "first", "tactic": "first", "severity": "max"})
                .reset_index()
                .sort_values("severity", ascending=False)
            )

            q = st.text_input("Filter Techniques", placeholder="ID or name...", label_visibility="collapsed")
            if q:
                tech_summary = tech_summary[
                    tech_summary["technique"].astype(str).str.contains(q, case=False, na=False)
                    | tech_summary["mitre_id"].astype(str).str.contains(q, case=False, na=False)
                ]

            cards_html = ['<div class="ttp-list">']
            for _, row in tech_summary.iterrows():
                cards_html.append(
                    f'<div class="ttp-card">'
                    f'<div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">'
                    f'<span class="ttp-title">{row["technique"]}</span>'
                    f'<span class="ttp-id">{row["mitre_id"]}</span>'
                    f'</div>'
                    f'<p class="ttp-tactic">{str(row["tactic"]).upper()}</p>'
                    f'</div>'
                )
            cards_html.append("</div>")
            st.markdown("".join(cards_html), unsafe_allow_html=True)

    st.write("")
    with st.container(border=True):
        _subhead("reports", "Framework Context Explorer")

        def severity_text(level):
            num = pd.to_numeric(level, errors="coerce")
            val = 0 if pd.isna(num) else num
            if val >= 15:
                return "CRITICAL"
            if val >= 12:
                return "HIGH"
            if val >= 8:
                return "MEDIUM"
            return "LOW"

        all_tactics = sorted(df["tactic"].dropna().unique().tolist())
        if not all_tactics:
            st.info("No MITRE tactics available.")
            return

        target_svg = icon_svg("mitre", size=14, color="#94A3B8")
        st.markdown(
            f'<div class="mitre-label">{target_svg}<span>Target Tactic for Deep Dive</span></div>',
            unsafe_allow_html=True,
        )
        selected_tactic = st.selectbox(
            "Target Tactic for Deep Dive",
            options=all_tactics,
            label_visibility="collapsed",
        )

        if selected_tactic:
            tactic_df = df[df["tactic"] == selected_tactic].copy()
            tactic_df["severity"] = tactic_df["severity"].apply(severity_text)
            tactic_df["created_at"] = pd.to_datetime(tactic_df["created_at"], errors="coerce")
            tactic_df = tactic_df.sort_values("created_at", ascending=False)
            tactic_df["created_at"] = tactic_df["created_at"].dt.strftime("%Y-%m-%d %H:%M:%S")

            st.dataframe(
                tactic_df[["created_at", "agent", "technique", "mitre_id", "severity"]],
                use_container_width=True,
                hide_index=True,
            )


if __name__ == "__main__":
    main()
    