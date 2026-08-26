import streamlit as st
from streamlit_autorefresh import st_autorefresh
import pandas as pd
import plotly.express as px
import logging
import time
import ast

PAGE_START = time.perf_counter()

from config import apply_enterprise_theme, ACCENT_BLUE
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import (
    render_kpi_card,
    render_empty_state,
    render_live_sync_indicator,
)

logger = logging.getLogger("SOC-Dashboard")


# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(
    page_title="AI-SOC | Global Dashboard",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()

check_auth()

st.session_state["current_page"] = "dashboard"

render_user_profile()

api = SOCAPI()


# =============================================================================
# DASHBOARD SPACING
# =============================================================================

st.markdown(
    """
    <style>
    .block-container {
        padding-top: 1.5rem !important;
        padding-bottom: 1rem !important;
    }

    div[data-testid="stVerticalBlock"] {
        gap: 0.8rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# =============================================================================
# REAL-TIME HEARTBEAT
# =============================================================================

refresh_rate = st.session_state.get(
    "refresh_interval",
    30000,
)

st_autorefresh(
    interval=refresh_rate,
    key="global_dash_refresh",
)

render_live_sync_indicator()


# =============================================================================
# DATA AGGREGATION
# =============================================================================

def fetch_dashboard_telemetry():
    """
    Retrieve dashboard telemetry exclusively from the FastAPI backend.

    No demo records or fabricated dashboard values are generated here.
    """

    try:
        alerts = api.get_alerts(limit=1000)
        incidents = api.get_incidents()
        analysis = api.get_analysis()
        health = api.get_health()

        return {
            "alerts": (
                pd.DataFrame(alerts)
                if alerts
                else pd.DataFrame()
            ),
            "incidents": (
                pd.DataFrame(incidents)
                if incidents
                else pd.DataFrame()
            ),
            "analysis": (
                analysis
                if isinstance(analysis, list)
                else []
            ),
            "health": (
                health
                if isinstance(health, dict)
                else {}
            ),
        }

    except Exception:
        logger.exception(
            "Failed to aggregate dashboard telemetry"
        )
        return None


# =============================================================================
# COLUMN HELPERS
# =============================================================================

def find_severity_column(df):
    if "severity" in df.columns:
        return "severity"

    if "level" in df.columns:
        return "level"

    return None


def get_critical_count(df):
    """
    Calculate critical alerts from actual alert severity data.

    Supports:
    - textual critical severity
    - numeric severity levels
    """

    if df.empty:
        return 0

    severity_col = find_severity_column(df)

    if not severity_col:
        return 0

    values = df[severity_col]

    numeric_values = pd.to_numeric(
        values,
        errors="coerce",
    )

    numeric_mask = (
        numeric_values.notna()
        & (numeric_values >= 13)
    )

    text_values = (
        values.astype(str)
        .str.strip()
        .str.lower()
    )

    text_mask = text_values.isin(
        [
            "critical",
            "crit",
        ]
    )

    return int(
        (numeric_mask | text_mask).sum()
    )


# =============================================================================
# REAL MITRE TACTIC DATA
# =============================================================================

def build_tactical_exposure(df_alerts):
    """
    Build MITRE ATT&CK tactical exposure exclusively
    from tactics present in real alert records.

    No fallback/demo values are used.
    """

    if df_alerts.empty:
        return pd.DataFrame()

    if "mitre_tactics" not in df_alerts.columns:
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
                    tactic_values.append(
                        str(parsed)
                    )

                continue

            except (ValueError, SyntaxError):
                pass

        if "," in value:

            tactic_values.extend(
                item.strip()
                for item in value.split(",")
                if item.strip()
            )

        else:
            tactic_values.append(value)

    if not tactic_values:
        return pd.DataFrame()

    tactical_df = pd.DataFrame(
        {
            "tactic": tactic_values
        }
    )

    tactical_df["tactic"] = (
        tactical_df["tactic"]
        .astype(str)
        .str.strip()
    )

    tactical_df = tactical_df[
        tactical_df["tactic"] != ""
    ]

    if tactical_df.empty:
        return pd.DataFrame()

    return (
        tactical_df
        .groupby("tactic")
        .size()
        .reset_index(name="count")
        .sort_values(
            "count",
            ascending=True,
        )
    )


# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():

    # -------------------------------------------------------------------------
    # HEADER
    # -------------------------------------------------------------------------

    st.markdown(
        '<p style="color:#3b82f6;font-weight:600;margin-bottom:0;">'
        'ENTERPRISE SIEM / GLOBAL OVERVIEW'
        '</p>',
        unsafe_allow_html=True,
    )

    st.title("Command Center Dashboard")

    st.markdown("---")


    # -------------------------------------------------------------------------
    # LOAD REAL DATA
    # -------------------------------------------------------------------------

    data = fetch_dashboard_telemetry()

    if data is None:

        st.error(
            "Critical Error: Unable to reach the SOC API Core."
        )

        return

    df_alerts = data["alerts"]
    df_incidents = data["incidents"]
    analysis = data["analysis"]
    health = data["health"]


    # -------------------------------------------------------------------------
    # ROW 1: MISSION CRITICAL KPIs
    # -------------------------------------------------------------------------

    kpi_cols = st.columns(
        3,
        gap="medium",
    )


    # -------------------------------------------------------------------------
    # CRITICAL THREATS
    # -------------------------------------------------------------------------

    with kpi_cols[0]:

        critical_count = get_critical_count(
            df_alerts
        )

        render_kpi_card(
            "Critical Threats",
            critical_count,
            delta=(
                "Critical severity detected"
                if critical_count > 0
                else "No critical threats"
            ),
            icon="☣️",
            is_critical=(
                critical_count > 0
            ),
        )


    # -------------------------------------------------------------------------
    # INCIDENTS
    # -------------------------------------------------------------------------

    with kpi_cols[1]:

        incident_count = len(
            df_incidents
        )

        render_kpi_card(
            "Open Incidents",
            incident_count,
            delta=(
                "Active incident records"
                if incident_count > 0
                else "No incident records"
            ),
            icon="📁",
        )


    # -------------------------------------------------------------------------
    # AI ANALYSIS
    # -------------------------------------------------------------------------

    with kpi_cols[2]:

        analysis_count = len(
            analysis
        )

        ollama_status = str(
            health.get(
                "ollama",
                ""
            )
        ).strip().lower()

        if ollama_status in [
            "online",
            "connected",
            "ready",
        ]:

            ai_status = "Ollama backend online"

        elif ollama_status:

            ai_status = (
                f"Ollama: "
                f"{ollama_status.upper()}"
            )

        else:

            ai_status = (
                "Ollama status unavailable"
            )

        render_kpi_card(
            "AI Analyses",
            analysis_count,
            delta=ai_status,
            icon="🧠",
        )


    # -------------------------------------------------------------------------
    # ROW 2: ALERT VELOCITY
    # -------------------------------------------------------------------------

    col_viz_1, col_viz_2 = st.columns(
        [2, 1],
        gap="medium",
    )


    # -------------------------------------------------------------------------
    # ALERT VOLUME TREND
    # -------------------------------------------------------------------------

    with col_viz_1:

        st.subheader(
            "Alert Volume Trend"
        )

        if (
            not df_alerts.empty
            and "created_at" in df_alerts.columns
        ):

            timestamps = pd.to_datetime(
                df_alerts["created_at"],
                errors="coerce",
            )

            trend_source = (
                df_alerts
                .copy()
            )

            trend_source["created_at"] = (
                timestamps
            )

            trend_source = (
                trend_source
                .dropna(
                    subset=[
                        "created_at"
                    ]
                )
            )

            if not trend_source.empty:

                trend_df = (
                    trend_source
                    .resample(
                        "h",
                        on="created_at",
                    )
                    .size()
                    .reset_index(
                        name="count"
                    )
                )

                if not trend_df.empty:

                    fig = px.area(
                        trend_df,
                        x="created_at",
                        y="count",
                        color_discrete_sequence=[
                            ACCENT_BLUE
                        ],
                        template="plotly_dark",
                    )

                    fig.update_layout(
                        xaxis_title=None,
                        yaxis_title="Events",
                        paper_bgcolor=(
                            "rgba(0,0,0,0)"
                        ),
                        plot_bgcolor=(
                            "rgba(0,0,0,0)"
                        ),
                        height=300,
                        margin=dict(
                            l=0,
                            r=0,
                            t=20,
                            b=0,
                        ),
                    )

                    st.plotly_chart(
                        fig,
                        width="stretch",
                        config={
                            "displayModeBar": False
                        },
                    )

                else:

                    render_empty_state(
                        "No alert trend data available"
                    )

            else:

                render_empty_state(
                    "No valid alert timestamps available"
                )

        else:

            render_empty_state(
                "No alert trend data available"
            )


    # -------------------------------------------------------------------------
    # SEVERITY BREAKDOWN
    # -------------------------------------------------------------------------

    with col_viz_2:

        st.subheader(
            "Severity Breakdown"
        )

        severity_col = find_severity_column(
            df_alerts
        )

        if (
            not df_alerts.empty
            and severity_col
        ):

            severity_values = pd.to_numeric(
                df_alerts[
                    severity_col
                ],
                errors="coerce",
            )

            pie_df = (
                pd.DataFrame(
                    {
                        "severity":
                            severity_values
                    }
                )
                .dropna()
                .groupby(
                    "severity"
                )
                .size()
                .reset_index(
                    name="count"
                )
            )

            if not pie_df.empty:

                fig_pie = px.pie(
                    pie_df,
                    names="severity",
                    values="count",
                    hole=0.6,
                    template="plotly_dark",
                )

                fig_pie.update_layout(
                    paper_bgcolor=(
                        "rgba(0,0,0,0)"
                    ),
                    height=300,
                    margin=dict(
                        l=10,
                        r=10,
                        t=10,
                        b=10,
                    ),
                )

                st.plotly_chart(
                    fig_pie,
                    width="stretch",
                    config={
                        "displayModeBar": False
                    },
                )

            else:

                render_empty_state(
                    "No valid severity data available"
                )

        else:

            render_empty_state(
                "No severity data available"
            )


    # -------------------------------------------------------------------------
    # ROW 3: THREAT / MITRE / HEALTH
    # -------------------------------------------------------------------------

    col_gauge, col_tactical, col_status = (
        st.columns(
            [1.15, 1.05, 1],
            gap="medium",
        )
    )


    # -------------------------------------------------------------------------
    # GLOBAL THREAT SCORE
    # -------------------------------------------------------------------------

    with col_gauge:

        st.subheader(
            "Global Threat Score"
        )

        threat_score = None

        if (
            not df_alerts.empty
            and "threat_score"
            in df_alerts.columns
        ):

            score_values = pd.to_numeric(
                df_alerts[
                    "threat_score"
                ],
                errors="coerce",
            ).dropna()

            if not score_values.empty:

                threat_score = float(
                    score_values.mean()
                )

        if threat_score is not None:

            threat_score = max(
                0,
                min(
                    threat_score,
                    100,
                ),
            )

            st.metric(
                "Current Score",
                f"{threat_score:.1f}",
            )

        else:

            render_empty_state(
                "No threat score available from backend"
            )


    # -------------------------------------------------------------------------
    # MITRE TACTICAL EXPOSURE
    # -------------------------------------------------------------------------

    with col_tactical:

        st.subheader(
            "Tactical Exposure"
        )

        tactical_df = (
            build_tactical_exposure(
                df_alerts
            )
        )

        if not tactical_df.empty:

            fig_bar = px.bar(
                tactical_df,
                x="count",
                y="tactic",
                orientation="h",
                color="count",
                color_continuous_scale="Blues",
                template="plotly_dark",
            )

            fig_bar.update_layout(
                xaxis_title=None,
                yaxis_title=None,
                height=300,
                showlegend=False,
                coloraxis_showscale=False,
                paper_bgcolor=(
                    "rgba(0,0,0,0)"
                ),
                plot_bgcolor=(
                    "rgba(0,0,0,0)"
                ),
                margin=dict(
                    l=0,
                    r=0,
                    t=0,
                    b=0,
                ),
            )

            st.plotly_chart(
                fig_bar,
                width="stretch",
                config={
                    "displayModeBar": False
                },
            )

        else:

            render_empty_state(
                "No MITRE tactic data available"
            )


    # -------------------------------------------------------------------------
    # INFRASTRUCTURE HEALTH
    # -------------------------------------------------------------------------

    with col_status:

        st.subheader(
            "Infrastructure Health"
        )

        if not health:

            render_empty_state(
                "Infrastructure health unavailable"
            )

        else:

            def render_health_row(
                label,
                status_val,
            ):

                if status_val is None:

                    display_status = "UNKNOWN"
                    color = "#f59e0b"

                else:

                    normalized = str(
                        status_val
                    ).strip().lower()

                    if normalized in [
                        "online",
                        "connected",
                        "ready",
                    ]:

                        display_status = "ONLINE"
                        color = "#22c55e"

                    elif normalized in [
                        "offline",
                        "disconnected",
                        "error",
                        "failed",
                    ]:

                        display_status = "OFFLINE"
                        color = "#ef4444"

                    else:

                        display_status = (
                            str(
                                status_val
                            ).upper()
                        )

                        color = "#f59e0b"

                html = (
                    '<div style="'
                    'display:flex;'
                    'justify-content:space-between;'
                    'align-items:center;'
                    'margin-bottom:15px;'
                    'border-bottom:1px solid #1e293b;'
                    'padding-bottom:8px;'
                    'width:100%;'
                    '">'
                    '<span style="'
                    'font-size:0.85rem;'
                    'color:#94a3b8;'
                    'white-space:nowrap;'
                    '">'
                    f'{label}'
                    '</span>'
                    f'<span style="'
                    f'color:{color};'
                    'font-size:0.75rem;'
                    'font-weight:700;'
                    'white-space:nowrap;'
                    '">'
                    f'● {display_status}'
                    '</span>'
                    '</div>'
                )

                st.markdown(
                    html,
                    unsafe_allow_html=True,
                )


            render_health_row(
                "API Gateway",
                health.get("status"),
            )

            render_health_row(
                "SQLite Database",
                health.get("database"),
            )

            render_health_row(
                "Wazuh Manager",
                health.get("wazuh"),
            )

            render_health_row(
                "Windows Agent",
                health.get(
                    "windows_agent"
                ),
            )

            render_health_row(
                "Ubuntu Agent",
                health.get(
                    "ubuntu_agent"
                ),
            )

            render_health_row(
                "Ollama LLM",
                health.get(
                    "ollama"
                ),
            )


# =============================================================================
# APPLICATION ENTRY POINT
# =============================================================================

if __name__ == "__main__":

    main()

    st.caption(
        f"Page render time: "
        f"{time.perf_counter() - PAGE_START:.2f} sec"
    )