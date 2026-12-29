import streamlit as st
import logging
import pandas as pd

# =============================================================================
# ABSOLUTE IMPORTS
# =============================================================================

from config import (
    apply_enterprise_theme,
    ACCENT_BLUE,
    BASE_URL,
)

from auth import (
    check_auth,
    render_user_profile,
)

from api import SOCAPI

from utils import (
    render_incident_timeline,
    render_mitre_widget,
    render_empty_state,
    render_risk_gauge,
)


# =============================================================================
# LOGGER
# =============================================================================

logger = logging.getLogger("SOC-IncidentManager")


# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(
    page_title="AI-SOC | Incident Manager",
    page_icon="📁",
    layout="wide",
    initial_sidebar_state="expanded",
)


# =============================================================================
# GLOBAL THEME
# =============================================================================

apply_enterprise_theme()


# =============================================================================
# SECURITY GATEKEEPER
# =============================================================================

check_auth()


# =============================================================================
# PAGE STATE
# =============================================================================

st.session_state["current_page"] = "incident_manager"


# =============================================================================
# SIDEBAR USER PROFILE
# =============================================================================

render_user_profile()


# =============================================================================
# API CLIENT
# =============================================================================

api = SOCAPI()


# =============================================================================
# PAGE-SPECIFIC STYLE
# =============================================================================

st.markdown(
    """
<style>

.block-container {
    max-width: 1250px !important;
    padding-top: 1.65rem !important;
    padding-bottom: 1.5rem !important;
    padding-left: 2rem !important;
    padding-right: 2rem !important;
}


/* ============================================================
   PAGE HEADINGS
   ============================================================ */

h1 {
    margin-top: 0 !important;
    margin-bottom: 0.35rem !important;
    line-height: 1.15 !important;
}

h2 {
    margin-top: 0.55rem !important;
    margin-bottom: 0.45rem !important;
    line-height: 1.2 !important;
}

h3 {
    margin-top: 0.45rem !important;
    margin-bottom: 0.35rem !important;
    line-height: 1.2 !important;
}

h4 {
    margin-top: 0.3rem !important;
    margin-bottom: 0.25rem !important;
    line-height: 1.2 !important;
}


/* ============================================================
   BLUE PAGE KICKER
   ============================================================ */

.page-kicker {
    color: #3b82f6;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.055em;
    line-height: 1.3;
    margin: 0 0 0.45rem 0;
}


/* ============================================================
   DIVIDERS
   ============================================================ */

hr {
    margin-top: 0.65rem !important;
    margin-bottom: 0.75rem !important;
    border-color: #243149 !important;
}


/* ============================================================
   COLUMNS
   ============================================================ */

div[data-testid="column"] {
    padding-top: 0 !important;
    padding-bottom: 0 !important;
}


/* ============================================================
   METRICS
   ============================================================ */

div[data-testid="stMetric"] {
    padding-top: 0.1rem !important;
    padding-bottom: 0.1rem !important;
}

div[data-testid="stMetricLabel"] {
    font-size: 0.78rem !important;
}

div[data-testid="stMetricValue"] {
    line-height: 1.15 !important;
}


/* ============================================================
   BUTTONS
   ============================================================ */

div.stButton > button,
div.stLinkButton > a {
    min-height: 2.25rem !important;
    border-radius: 6px !important;
}


/* ============================================================
   TABS
   ============================================================ */

button[data-baseweb="tab"] {
    font-size: 0.76rem !important;
    font-weight: 600 !important;
    padding-left: 0.55rem !important;
    padding-right: 0.55rem !important;
}


/* ============================================================
   NATIVE BORDERED PANELS
   ============================================================ */

div[data-testid="stVerticalBlockBorderWrapper"] {
    border-radius: 8px !important;
}


/* ============================================================
   HOST NAME
   ============================================================ */

.host-name-text {
    font-size: 1.08rem;
    font-weight: 700;
    color: #f8fafc;
    line-height: 1.3;
    overflow-wrap: anywhere;
    word-break: break-word;
}


/* ============================================================
   INCIDENT ID
   ============================================================ */

.incident-id-text {
    font-family: "JetBrains Mono", monospace;
    font-size: 0.73rem;
    color: #cbd5e1;
    overflow-wrap: anywhere;
    word-break: break-word;
}


/* ============================================================
   VERDICT TEXT
   ============================================================ */

.verdict-text {
    font-size: 0.76rem;
    font-weight: 700;
}


/* ============================================================
   SMALL FOOTER
   ============================================================ */

.page-info {
    text-align: center;
    color: #64748b;
    padding: 0.55rem;
    font-size: 0.72rem;
}


/* ============================================================
   SIDEBAR
   ============================================================ */

section[data-testid="stSidebar"] .block-container {
    padding-top: 1.25rem !important;
    padding-left: 0.75rem !important;
    padding-right: 0.75rem !important;
}


/* ============================================================
   INCIDENT SELECTOR
   ============================================================ */

section[data-testid="stSidebar"] div[data-baseweb="select"] {
    border-radius: 6px !important;
}

</style>
""",
    unsafe_allow_html=True,
)


# =============================================================================
# DATA LOGIC
# =============================================================================

def fetch_incident_data():
    """
    Retrieves incident telemetry, AI analysis history,
    and the real alerts associated with each incident.
    """

    try:

        with st.spinner("Fetching case files..."):

            incidents = api.get_incidents()

            analysis = api.get_analysis()

            # -----------------------------------------------------------------
            # Fetch real alerts from the backend.
            #
            # The /incidents endpoint does not embed nested alert records.
            # The /alerts endpoint provides incident_sid, allowing us to
            # associate each alert with its correlated incident.
            # -----------------------------------------------------------------

            alerts = api.get_alerts(
                limit=500
            )

            return {
                "incidents": incidents if incidents else [],

                "analysis_map": {
                    a.get("incident_id"): a
                    for a in analysis
                    if a.get("incident_id")
                } if analysis else {},

                "alerts": alerts if alerts else [],
            }

    except Exception as e:

        logger.error(
            f"Failed to fetch incident context: {e}",
            exc_info=True,
        )

        return {
            "incidents": [],
            "analysis_map": {},
            "alerts": [],
        }


# =============================================================================
# TIMELINE TIMESTAMP FORMATTER
# =============================================================================

def format_timeline_timestamp(timestamp):
    """
    Converts backend/Wazuh timestamps to IST for dashboard display.

    Source timestamps are treated as UTC.
    This changes presentation only and does not modify system time.
    """

    if not timestamp:
        return "Unknown"

    try:

        parsed = pd.to_datetime(
            timestamp,
            errors="coerce",
            utc=True,
        )

        if pd.isna(parsed):
            return str(timestamp)[:19]

        parsed = parsed.tz_convert(
            "Asia/Kolkata"
        )

        return parsed.strftime(
            "%d-%b-%Y %H:%M:%S"
        )

    except Exception:

        return str(timestamp)[:19]


# =============================================================================
# INCIDENT SUMMARY HEADER
# =============================================================================

def render_summary_header(incidents: list):

    st.markdown(
        """
        <div class="page-kicker">
            CASE MANAGEMENT / FORENSICS
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.title("Incident Manager")

    st.markdown("---")

    # -------------------------------------------------------------------------
    # Metrics
    # -------------------------------------------------------------------------

    total = len(incidents)

    critical = len(
        [
            incident
            for incident in incidents
            if incident.get("severity", 0) >= 13
        ]
    )

    avg_severity = (
        round(
            sum(
                incident.get("severity", 0)
                for incident in incidents
            ) / total,
            1,
        )
        if total > 0
        else 0
    )

    m1, m2, m3, m4 = st.columns(
        4,
        gap="medium",
    )

    with m1:
        st.metric(
            "Active Investigations",
            total,
        )

    with m2:
        st.metric(
            "Critical Escalations",
            critical,
            delta=f"{critical} High Priority",
            delta_color="inverse",
        )

    with m3:
        st.metric(
            "Avg Severity",
            avg_severity,
        )

    with m4:
        st.metric(
            "Status",
            "Operational",
        )


# =============================================================================
# REPORT DOWNLOAD URL
# =============================================================================

def report_download_url(report_id, file_type: str) -> str:

    return (
        f"{BASE_URL}/reports/download/"
        f"{report_id}/{file_type}"
    )


# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():

    # =========================================================================
    # 1. DATA
    # =========================================================================

    data = fetch_incident_data()

    incidents = data["incidents"]

    analysis_map = data["analysis_map"]

    all_alerts = data["alerts"]


    # =========================================================================
    # 2. HEADER
    # =========================================================================

    render_summary_header(incidents)


    # =========================================================================
    # 3. EMPTY STATE
    # =========================================================================

    if not incidents:

        render_empty_state(
            "No security incidents found",
            (
                "Once the correlation engine groups alerts, "
                "cases will appear here."
            ),
        )

        return


    # =========================================================================
    # 4. CASE NAVIGATOR
    # =========================================================================

    st.sidebar.divider()

    st.sidebar.subheader(
        "📂 Case Navigator"
    )

    search_q = st.sidebar.text_input(
        "Search Case ID",
        placeholder="INC-...",
    )

    filtered_inc = incidents

    if search_q:

        search_value = search_q.lower().strip()

        filtered_inc = [
            incident
            for incident in incidents
            if search_value
            in str(
                incident.get(
                    "incident_id",
                    incident.get("id", ""),
                )
            ).lower()
        ]

    if not filtered_inc:

        st.warning(
            "No incidents match the current search."
        )

        return


    # =========================================================================
    # INCIDENT OPTIONS
    # =========================================================================

    # Use the incident ID itself as the actual selectbox value.
    # This keeps the selection stable and avoids dictionary-label problems.

    incident_lookup = {}

    incident_ids = []

    for incident in filtered_inc:

        incident_id = incident.get(
            "incident_id",
            incident.get("id"),
        )

        if not incident_id:
            continue

        incident_id = str(incident_id)

        incident_lookup[incident_id] = incident

        incident_ids.append(
            incident_id
        )


    def format_incident_option(incident_id):
        """
        Controls only how each incident appears in the dropdown.
        The actual selected value remains the incident ID.
        """

        incident = incident_lookup.get(
            incident_id,
            {},
        )

        agent_name = str(
            incident.get(
                "agent_name",
                "Unknown",
            )
            or "Unknown"
        )

        severity = incident.get(
            "severity",
            "N/A",
        )

        return (
            f"{incident_id}  |  "
            f"{agent_name}  |  "
            f"Severity {severity}"
        )


    selected_incident_id = st.sidebar.selectbox(
        "Select Target Incident",
        options=incident_ids,
        format_func=format_incident_option,
        key="incident_selector",
    )


    active_inc = incident_lookup.get(
        selected_incident_id,
        {},
    )


    active_sid = active_inc.get(
        "incident_id",
        active_inc.get("id"),
    )


    # =========================================================================
    # REAL ALERTS FOR SELECTED INCIDENT
    # =========================================================================

    active_alerts = [
        alert
        for alert in all_alerts
        if alert.get("incident_sid") == active_sid
    ]


    # =========================================================================
    # 5. CASE HEADER
    # =========================================================================

    st.subheader(
        f"Technical Case: {active_sid}"
    )


    # =========================================================================
    # 6. ACTION TOOLBAR
    # =========================================================================

    col_act1, col_act2, col_act3 = st.columns(
        [1.25, 1.25, 1.25],
        gap="medium",
    )


    # -------------------------------------------------------------------------
    # COPILOT
    # -------------------------------------------------------------------------

    with col_act1:

        if st.button(
            "🤖 VIEW IN COPILOT",
            width="stretch",
            type="primary",
        ):

            st.session_state.active_incident_id = (
                active_sid
            )

            st.switch_page(
                "pages/4_🤖_SOC_Copilot.py"
            )


    # -------------------------------------------------------------------------
    # REPORT
    # -------------------------------------------------------------------------

    with col_act2:

        if st.button(
            "📄 GENERATE REPORT",
            width="stretch",
        ):

            st.info(
                "Report generation is handled automatically "
                "by the backend pipeline."
            )


    # -------------------------------------------------------------------------
    # RESOLVE
    # -------------------------------------------------------------------------

    with col_act3:

        st.button(
            "✅ RESOLVE CASE",
            width="stretch",
            disabled=True,
            help="Available in Version 3",
        )


    # =========================================================================
    # 7. FORENSIC TABS
    # =========================================================================

    (
        t_assess,
        t_time,
        t_ttp,
        t_docs,
    ) = st.tabs(
        [
            "📊 TECHNICAL ASSESSMENT",
            "🕒 ATTACK TIMELINE",
            "🎯 MITRE & IOCs",
            "📁 ARTIFACTS",
        ]
    )


    # =========================================================================
    # TAB 1 — TECHNICAL ASSESSMENT
    # =========================================================================

    with t_assess:

        c1, c2 = st.columns(
            [1.05, 2.5],
            gap="medium",
        )


        # =====================================================================
        # LEFT PANEL
        # =====================================================================

        with c1:

            sev_lvl = active_inc.get(
                "severity",
                0,
            )

            try:

                risk_score = min(
                    int(float(sev_lvl) * 6.6),
                    100,
                )

            except (
                TypeError,
                ValueError,
            ):

                risk_score = 0


            # -----------------------------------------------------------------
            # RISK GAUGE
            # -----------------------------------------------------------------

            render_risk_gauge(
                risk_score,
                "Incident Risk",
                key="incident_risk_gauge",
            )


            # -----------------------------------------------------------------
            # HOST CONTEXT
            # -----------------------------------------------------------------

            st.markdown(
                "#### Host Context"
            )

            agent_name = str(
                active_inc.get(
                    "agent_name",
                    "N/A",
                )
                or "N/A"
            )

            incident_value = str(
                active_inc.get(
                    "incident_id",
                    active_inc.get(
                        "id",
                        "N/A",
                    ),
                )
                or "N/A"
            )


            with st.container(border=True):

                st.caption("Agent")

                st.markdown(
                    f'<div class="host-name-text">{agent_name}</div>',
                    unsafe_allow_html=True,
                )

                st.caption("Incident ID")

                st.code(
                    incident_value,
                    language=None,
                )


        # =====================================================================
        # RIGHT PANEL
        # =====================================================================

        with c2:

            with st.container(border=True):

                st.markdown(
                    "### AI Summary"
                )

                report = analysis_map.get(
                    active_sid
                )


                if report:

                    threat_level = str(
                        report.get(
                            "threat_level",
                            "Unknown",
                        )
                        or "Unknown"
                    ).upper()


                    # ---------------------------------------------------------
                    # VERDICT
                    # ---------------------------------------------------------

                    st.success(
                        f"OLLAMA VERDICT: {threat_level}"
                    )


                    # ---------------------------------------------------------
                    # AI RESPONSE
                    # ---------------------------------------------------------

                    ai_response = report.get(
                        "ai_response",
                        "No summary available.",
                    )


                    if ai_response:

                        st.markdown(
                            ai_response
                        )

                    else:

                        st.info(
                            "No AI summary available."
                        )


                    # ---------------------------------------------------------
                    # MODEL
                    # ---------------------------------------------------------

                    st.caption(
                        f"Confidence: "
                        f"{report.get('confidence_score', 'N/A')} "
                        f"| Model: "
                        f"{report.get('model_name', 'Unknown')}"
                    )


                else:

                    st.info(
                        "No AI technical assessment "
                        "has been generated yet."
                    )


    # =========================================================================
    # TAB 2 — ATTACK TIMELINE
    # =========================================================================

    with t_time:

        st.markdown(
            "### Chronological Event Chain"
        )

        alerts = active_alerts

        if alerts:

            timeline_events = []

            for alert in alerts[:15]:

                timestamp = (
                    alert.get("timestamp")
                    or alert.get(
                        "created_at",
                        "Unknown",
                    )
                )

                timeline_events.append(
                    {
                        "timestamp": format_timeline_timestamp(
                            timestamp
                        ),

                        "action": alert.get(
                            "description",
                            "Unknown Alert",
                        ),

                        "details": (
                            f"Rule: "
                            f"{alert.get('rule_id', 'N/A')} "
                            f"| Severity: "
                            f"{alert.get('severity', 'N/A')}"
                        ),
                    }
                )

            render_incident_timeline(
                timeline_events
            )

        else:

            st.markdown(
                f"**Incident Discovery:** "
                f"{format_timeline_timestamp(active_inc.get('start_time'))}"
            )

            st.markdown(
                f"**Last Activity:** "
                f"{format_timeline_timestamp(active_inc.get('end_time'))}"
            )

            st.info(
                "Direct alert telemetry is available "
                "in the Security Monitor."
            )


    # =========================================================================
    # TAB 3 — MITRE & IOCS
    # =========================================================================

    with t_ttp:

        col_m1, col_m2 = st.columns(
            2,
            gap="medium",
        )


        # ---------------------------------------------------------------------
        # MITRE
        # ---------------------------------------------------------------------

        with col_m1:

            st.markdown(
                "### MITRE TTPs"
            )

            # -----------------------------------------------------------------
            # Derive MITRE IDs directly from the real alerts associated with
            # the selected incident.
            # -----------------------------------------------------------------

            mitre_ids = sorted(
                {
                    mitre_id
                    for alert in active_alerts
                    for mitre_id in (
                        alert.get("mitre_ids") or []
                    )
                    if mitre_id
                }
            )

            if mitre_ids:

                render_mitre_widget(
                    mitre_ids
                )

            else:

                st.warning(
                    "No MITRE techniques mapped "
                    "for this case."
                )


        # ---------------------------------------------------------------------
        # IOC
        # ---------------------------------------------------------------------

        with col_m2:

            st.markdown(
                "### Evidence Indicators"
            )

            # -----------------------------------------------------------------
            # Derive IOCs directly from the actual alerts belonging to this
            # incident.
            # -----------------------------------------------------------------

            incident_ioc_ips = sorted(
                {
                    ip
                    for alert in active_alerts
                    for ip in (
                        alert.get("ioc_ips") or []
                    )
                    if ip
                }
            )

            incident_ioc_hashes = sorted(
                {
                    value
                    for alert in active_alerts
                    for value in (
                        alert.get("ioc_hashes") or []
                    )
                    if value
                }
            )

            incident_ioc_domains = sorted(
                {
                    domain
                    for alert in active_alerts
                    for domain in (
                        alert.get("ioc_domains") or []
                    )
                    if domain
                }
            )

            incident_ioc_users = sorted(
                {
                    user
                    for alert in active_alerts
                    for user in (
                        alert.get("ioc_users") or []
                    )
                    if user
                }
            )

            ioc_data = {}

            if incident_ioc_ips:
                ioc_data["ips"] = incident_ioc_ips

            if incident_ioc_hashes:
                ioc_data["hashes"] = incident_ioc_hashes

            if incident_ioc_domains:
                ioc_data["domains"] = incident_ioc_domains

            if incident_ioc_users:
                ioc_data["users"] = incident_ioc_users

            if ioc_data:

                st.json(
                    ioc_data
                )

            else:

                st.info(
                    "No network or file-based IOCs "
                    "correlated."
                )


    # =========================================================================
    # TAB 4 — ARTIFACTS
    # =========================================================================

    with t_docs:

        st.markdown(
            "### Incident Documentation"
        )

        try:

            reports = api.get_reports()

        except Exception as e:

            logger.error(
                f"Failed to retrieve reports: {e}",
                exc_info=True,
            )

            reports = []


        # ---------------------------------------------------------------------
        # Report.incident_id is the database Incident UUID.
        # active_sid is the human-readable incident ID.
        # Therefore filter using active_inc["id"].
        # ---------------------------------------------------------------------

        active_incident_uuid = active_inc.get(
            "id"
        )

        incident_reports = [
            report
            for report in reports
            if active_incident_uuid
            and str(
                report.get(
                    "incident_id",
                    "",
                )
            ) == str(
                active_incident_uuid
            )
        ]


        if not incident_reports:

            st.info(
                "No report has been generated for this incident yet."
            )

        else:

            # -----------------------------------------------------------------
            # TABLE HEADER
            # -----------------------------------------------------------------

            h1, h2, h3, h4 = st.columns(
                [5, 1, 1, 1],
                gap="medium",
            )

            h1.markdown("**REPORT**")
            h2.markdown("**MARKDOWN**")
            h3.markdown("**PDF**")
            h4.markdown("**JSON**")

            st.divider()


            # -----------------------------------------------------------------
            # INCIDENT-SPECIFIC REPORTS
            # -----------------------------------------------------------------

            for report in incident_reports:

                report_number = report.get(
                    "report_number",
                    "Unknown Report",
                )

                report_id = report.get(
                    "id"
                )

                c1, c2, c3, c4 = st.columns(
                    [5, 1, 1, 1],
                    gap="medium",
                )


                # -------------------------------------------------------------
                # REPORT
                # -------------------------------------------------------------

                with c1:

                    st.markdown(
                        f"📄 **{report_number}**"
                    )


                # -------------------------------------------------------------
                # MARKDOWN
                # -------------------------------------------------------------

                with c2:

                    if report_id:

                        st.link_button(
                            "⬇️",
                            report_download_url(
                                report_id,
                                "md",
                            ),
                        )


                # -------------------------------------------------------------
                # PDF
                # -------------------------------------------------------------

                with c3:

                    if report_id:

                        st.link_button(
                            "⬇️",
                            report_download_url(
                                report_id,
                                "pdf",
                            ),
                        )


                # -------------------------------------------------------------
                # JSON
                # -------------------------------------------------------------

                with c4:

                    if report_id:

                        st.link_button(
                            "⬇️",
                            report_download_url(
                                report_id,
                                "json",
                            ),
                        )


                st.divider()


# =============================================================================
# APPLICATION ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    main()