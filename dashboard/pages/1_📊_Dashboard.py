import streamlit as st
from streamlit_autorefresh import st_autorefresh
import pandas as pd
import plotly.express as px
import logging
import time
import ast


PAGE_START = time.perf_counter()


from config import apply_enterprise_theme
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
# DASHBOARD STYLING
# =============================================================================

st.markdown(
    """
    <style>

    /* ===================================================================== */
    /* MAIN CONTENT                                                          */
    /* ===================================================================== */

    .block-container {
        max-width: 1250px;
        padding-top: 1.45rem !important;
        padding-bottom: 0.8rem !important;
    }


    /* ===================================================================== */
    /* HEADINGS                                                              */
    /* ===================================================================== */

    h1 {
        margin-top: 0;
        margin-bottom: 0.25rem;
    }

    h2 {
        margin-top: 0;
        margin-bottom: 0.35rem;
    }

    h3 {
        margin-top: 0;
        margin-bottom: 0.25rem;
    }


    /* ===================================================================== */
    /* DASHBOARD SECTION LABELS                                              */
    /* ===================================================================== */

    .dashboard-kicker {
        color: #3b82f6;
        font-size: 0.68rem;
        font-weight: 700;
        letter-spacing: 0.11em;
        margin-bottom: 0.25rem;
    }

    .dashboard-section {
        color: #3b82f6;
        font-size: 0.68rem;
        font-weight: 700;
        letter-spacing: 0.10em;
        margin-top: 0.55rem;
        margin-bottom: 0.35rem;
    }


    /* ===================================================================== */
    /* KPI CARDS                                                             */
    /* ===================================================================== */

    div[data-testid="stMetric"] {
        background: #111827;
        border: 1px solid #263244;
        border-radius: 8px;
        padding: 9px 13px;
    }

    div[data-testid="stMetricLabel"] {
        font-size: 0.67rem;
    }

    div[data-testid="stMetricValue"] {
        font-size: 1.8rem;
    }


    /* ===================================================================== */
    /* CHART SPACING                                                         */
    /* ===================================================================== */

    .js-plotly-plot {
        margin-top: -0.15rem;
    }


    /* ===================================================================== */
    /* INFRASTRUCTURE HEALTH                                                 */
    /* ===================================================================== */

    .health-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        width: 100%;
        padding: 8px 0;
        border-bottom: 1px solid #1e293b;
    }

    .health-label {
        color: #94a3b8;
        font-size: 0.78rem;
        white-space: nowrap;
    }

    .health-status {
        font-size: 0.72rem;
        font-weight: 700;
        white-space: nowrap;
    }


    /* ===================================================================== */
    /* EMPTY STATE                                                           */
    /* ===================================================================== */

    .dashboard-empty {
        min-height: 150px;
        display: flex;
        align-items: center;
        justify-content: center;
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
    300000,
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

        alerts = api.get_alerts(
            limit=1000
        )

        incidents = api.get_incidents()

        analysis = api.get_analysis()

        health = api.get_health()

        metrics = api.get_metrics()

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
                if isinstance(
                    analysis,
                    list,
                )
                else []
            ),

            "health": (
                health
                if isinstance(
                    health,
                    dict,
                )
                else {}
            ),

            "metrics": (
                metrics
                if isinstance(
                    metrics,
                    dict,
                )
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

    severity_col = find_severity_column(
        df
    )

    if not severity_col:
        return 0

    values = df[
        severity_col
    ]

    numeric_values = pd.to_numeric(
        values,
        errors="coerce",
    )

    numeric_mask = (
        numeric_values.notna()
        & (
            numeric_values >= 13
        )
    )

    text_values = (
        values
        .astype(str)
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
        (
            numeric_mask
            | text_mask
        ).sum()
    )


# =============================================================================
# DERIVED GLOBAL RISK SCORE
# =============================================================================

def calculate_global_risk_score(df_alerts):
    """
    Calculate a transparent dashboard-derived risk score from
    real alert severity values.

    Wazuh severity is normalized against the 0-15 severity range:

        average severity / 15 * 100

    This is NOT an external threat-intelligence score and is NOT
    presented as backend telemetry.

    Returns:
        float or None
    """

    if df_alerts.empty:
        return None

    severity_col = find_severity_column(
        df_alerts
    )

    if not severity_col:
        return None

    severity_values = pd.to_numeric(
        df_alerts[
            severity_col
        ],
        errors="coerce",
    ).dropna()

    if severity_values.empty:
        return None

    average_severity = float(
        severity_values.mean()
    )

    score = (
        average_severity
        / 15.0
        * 100.0
    )

    return max(
        0.0,
        min(
            score,
            100.0,
        ),
    )


# =============================================================================
# MITRE TACTICAL EXPOSURE
# =============================================================================

def build_tactical_exposure(
    df_alerts
):
    """
    Build MITRE ATT&CK tactical exposure
    exclusively from tactics present in
    real alert records.

    No fallback/demo values are used.
    """

    if df_alerts.empty:
        return pd.DataFrame()

    if (
        "mitre_tactics"
        not in df_alerts.columns
    ):
        return pd.DataFrame()

    tactic_values = []

    for value in df_alerts[
        "mitre_tactics"
    ].dropna():

        if isinstance(
            value,
            list,
        ):

            tactic_values.extend(
                value
            )

            continue

        if not isinstance(
            value,
            str,
        ):

            continue

        value = value.strip()

        if not value:
            continue

        if (
            value.startswith("[")
            and value.endswith("]")
        ):

            try:

                parsed = ast.literal_eval(
                    value
                )

                if isinstance(
                    parsed,
                    list,
                ):

                    tactic_values.extend(
                        parsed
                    )

                elif parsed:

                    tactic_values.append(
                        str(parsed)
                    )

                continue

            except (
                ValueError,
                SyntaxError,
            ):

                pass

        if "," in value:

            tactic_values.extend(
                item.strip()
                for item
                in value.split(",")
                if item.strip()
            )

        else:

            tactic_values.append(
                value
            )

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
        .reset_index(
            name="count"
        )
        .sort_values(
            "count",
            ascending=True,
        )
    )


# =============================================================================
# HEALTH STATUS
# =============================================================================

def get_health_status(
    status_val
):
    """
    Convert backend health state into
    a display label and semantic indicator.
    """

    if status_val is None:

        return (
            "UNKNOWN",
            "🟠",
        )

    normalized = str(
        status_val
    ).strip().lower()

    if normalized in [
        "online",
        "connected",
        "ready",
    ]:

        return (
            "ONLINE",
            "🟢",
        )

    if normalized in [
        "offline",
        "disconnected",
        "error",
        "failed",
    ]:

        return (
            "OFFLINE",
            "🔴",
        )

    return (
        str(
            status_val
        ).upper(),
        "🟠",
    )


def render_health_row(
    label,
    status_val,
):
    """
    Render infrastructure health
    using native Streamlit components.

    This avoids raw HTML status markup
    appearing as text in the interface.
    """

    display_status, indicator = (
        get_health_status(
            status_val
        )
    )

    col_label, col_status = (
        st.columns(
            [2.2, 1],
            gap="small",
        )
    )

    with col_label:

        st.markdown(
            f"**{label}**"
        )

    with col_status:

        st.markdown(
            f"{indicator} **{display_status}**"
        )

    st.markdown(
        """
        <hr style="
            margin:2px 0 7px 0;
            border:0;
            border-top:1px solid #1e293b;
        ">
        """,
        unsafe_allow_html=True,
    )


# =============================================================================
# CHART COLORS
# =============================================================================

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

    # =========================================================================
    # HEADER
    # =========================================================================

    st.markdown(
        """
        <div class="dashboard-kicker">
            ENTERPRISE SIEM / GLOBAL OVERVIEW
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.title(
        "Command Center Dashboard"
    )


    # =========================================================================
    # LOAD REAL DATA
    # =========================================================================

    data = fetch_dashboard_telemetry()

    if data is None:

        st.error(
            "Critical Error: Unable to reach the SOC API Core."
        )

        return


    df_alerts = data[
        "alerts"
    ]

    df_incidents = data[
        "incidents"
    ]

    analysis = data[
        "analysis"
    ]

    health = data[
        "health"
    ]

    metrics = data[
        "metrics"
    ]


    # =========================================================================
    # SOC OPERATIONS SNAPSHOT
    # =========================================================================

    st.markdown(
        """
        <div class="dashboard-section">
            SOC OPERATIONS SNAPSHOT
        </div>
        """,
        unsafe_allow_html=True,
    )


    # =========================================================================
    # KPI ROW
    # =========================================================================

    kpi_col1, kpi_col2, kpi_col3, kpi_col4 = (
        st.columns(
            4,
            gap="medium",
        )
    )


    # =========================================================================
    # CRITICAL THREATS
    # =========================================================================

    with kpi_col1:

        critical_count = (
            get_critical_count(
                df_alerts
            )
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


    # =========================================================================
    # OPEN INCIDENTS
    # =========================================================================

    with kpi_col2:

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


    # =========================================================================
    # AI ANALYSES
    # =========================================================================

    with kpi_col3:

        analysis_count = len(
            analysis
        )

        ollama_status = str(
            health.get(
                "ollama",
                "",
            )
        ).strip().lower()

        if ollama_status in [
            "online",
            "connected",
            "ready",
        ]:

            ai_status = (
                "Ollama backend online"
            )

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


    # =========================================================================
    # REPORTS
    # =========================================================================

    with kpi_col4:

        reports_count = metrics.get(
            "reports",
            0,
        )

        render_kpi_card(
            "Reports",
            reports_count,
            delta=(
                "Generated incident reports"
                if reports_count > 0
                else "No reports generated"
            ),
            icon="📄",
        )


    # =========================================================================
    # ALERT ANALYTICS
    # =========================================================================

    st.markdown(
        """
        <div class="dashboard-section">
            ALERT ANALYTICS
        </div>
        """,
        unsafe_allow_html=True,
    )


    viz_col1, viz_col2 = (
        st.columns(
            [2, 1],
            gap="medium",
        )
    )


    # =========================================================================
    # ALERT VOLUME TREND
    # =========================================================================

    with viz_col1:

        st.subheader(
            "Alert Volume Trend"
        )

        if (
            not df_alerts.empty
            and "created_at"
            in df_alerts.columns
        ):

            trend_source = (
                df_alerts.copy()
            )

            trend_source[
                "created_at"
            ] = pd.to_datetime(
                trend_source[
                    "created_at"
                ],
                errors="coerce",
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
                            CHART_BLUE
                        ],
                        template="plotly_dark",
                    )

                    fig.update_traces(
                        line_width=2,
                        fill="tozeroy",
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
                        height=275,
                        margin=dict(
                            l=0,
                            r=0,
                            t=10,
                            b=0,
                        ),
                        font=dict(
                            color="#cbd5e1"
                        ),
                    )

                    fig.update_xaxes(
                        gridcolor="#1e293b",
                        zerolinecolor="#1e293b",
                    )

                    fig.update_yaxes(
                        gridcolor="#1e293b",
                        zerolinecolor="#1e293b",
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


    # =========================================================================
    # SEVERITY BREAKDOWN
    # =========================================================================

    with viz_col2:

        st.subheader(
            "Severity Breakdown"
        )

        severity_col = (
            find_severity_column(
                df_alerts
            )
        )

        if (
            not df_alerts.empty
            and severity_col
        ):

            severity_values = (
                pd.to_numeric(
                    df_alerts[
                        severity_col
                    ],
                    errors="coerce",
                )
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

                pie_df[
                    "severity"
                ] = (
                    pie_df[
                        "severity"
                    ]
                    .astype(int)
                    .astype(str)
                )

                colors = [
                    SEVERITY_COLORS.get(
                        severity,
                        "#3b82f6",
                    )
                    for severity
                    in pie_df[
                        "severity"
                    ]
                ]

                fig_pie = px.pie(
                    pie_df,
                    names="severity",
                    values="count",
                    hole=0.60,
                    template="plotly_dark",
                )

                fig_pie.update_traces(
                    marker=dict(
                        colors=colors,
                        line=dict(
                            color="#0f172a",
                            width=2,
                        ),
                    ),
                    textinfo="percent",
                    hovertemplate=(
                        "Severity %{label}"
                        "<br>Alerts: %{value}"
                        "<br>%{percent}"
                        "<extra></extra>"
                    ),
                )

                fig_pie.update_layout(
                    paper_bgcolor=(
                        "rgba(0,0,0,0)"
                    ),
                    plot_bgcolor=(
                        "rgba(0,0,0,0)"
                    ),
                    height=275,
                    margin=dict(
                        l=0,
                        r=0,
                        t=0,
                        b=0,
                    ),
                    legend=dict(
                        font=dict(
                            color="#cbd5e1"
                        )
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


    # =========================================================================
    # SECURITY POSTURE
    # =========================================================================

    st.markdown(
        """
        <div class="dashboard-section">
            SECURITY POSTURE
        </div>
        """,
        unsafe_allow_html=True,
    )


    posture_col1, posture_col2, posture_col3 = (
        st.columns(
            [1.05, 1.05, 1],
            gap="medium",
        )
    )


    # =========================================================================
    # GLOBAL RISK SCORE
    # =========================================================================

    with posture_col1:

        st.subheader(
            "Global Risk Score"
        )

        risk_score = (
            calculate_global_risk_score(
                df_alerts
            )
        )

        if risk_score is not None:

            # -----------------------------------------------------------------
            # Native Streamlit container.
            # Avoids multiline HTML being interpreted as code.
            # -----------------------------------------------------------------

            with st.container(
                border=True
            ):

                st.metric(
                    "Derived Risk Score",
                    f"{risk_score:.1f} / 100",
                )

                st.caption(
                    "Based on actual Wazuh alert severity"
                )

                st.caption(
                    "Dashboard-derived metric; not external threat intelligence."
                )

        else:

            render_empty_state(
                "No alert severity data available"
            )


    # =========================================================================
    # MITRE TACTICAL EXPOSURE
    # =========================================================================

    with posture_col2:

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
                color_continuous_scale=[
                    "#1e3a8a",
                    "#3b82f6",
                    "#60a5fa",
                ],
                template="plotly_dark",
            )

            fig_bar.update_layout(
                xaxis_title=None,
                yaxis_title=None,
                height=275,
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
                    t=5,
                    b=0,
                ),
                font=dict(
                    color="#cbd5e1"
                ),
            )

            fig_bar.update_xaxes(
                gridcolor="#1e293b",
                zerolinecolor="#1e293b",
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


    # =========================================================================
    # INFRASTRUCTURE HEALTH
    # =========================================================================

    with posture_col3:

        st.subheader(
            "Infrastructure Health"
        )

        if not health:

            render_empty_state(
                "Infrastructure health unavailable"
            )

        else:

            render_health_row(
                "API Gateway",
                health.get(
                    "status"
                ),
            )

            render_health_row(
                "SQLite Database",
                health.get(
                    "database"
                ),
            )

            render_health_row(
                "Wazuh Manager",
                health.get(
                    "wazuh"
                ),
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