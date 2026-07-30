import streamlit as st
import logging
import time

# Absolute imports from the dashboard structure
from config import  apply_enterprise_theme, ACCENT_BLUE
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import ( 
    render_incident_timeline, 
    render_mitre_widget,
    render_empty_state,
    render_risk_gauge
)

# Logger Configuration
logger = logging.getLogger("SOC-IncidentManager")

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(
    page_title="AI-SOC | Incident Manager",
    page_icon="📁",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Apply Global Design
apply_enterprise_theme()

# Security Gatekeeper
check_auth()

# Sidebar Identity
render_user_profile()

# Initialize API Client
api = SOCAPI()

# =============================================================================
# DATA LOGIC: INCIDENT CONTEXT
# =============================================================================

def fetch_incident_data():
    """
    Retrieves full incident telemetry and analysis history.
    """
    try:
        with st.spinner("Fetching case files..."):
            incidents = api.get_incidents()
            # Analysis history is needed to link AI assessments to cases
            analysis = api.get_analysis()
            return {
                "incidents": incidents if incidents else [],
                "analysis_map": {a.get('incident_id'): a for a in analysis} if analysis else {}
            }
    except Exception as e:
        logger.error(f"Failed to fetch incident context: {e}")
        return {"incidents": [], "analysis_map": {}}

# =============================================================================
# UI COMPONENT: INCIDENT HEADER
# =============================================================================

def render_summary_header(incidents: list):
    """Renders high-level case metrics."""
    st.markdown('<p style="color: #3b82f6; font-weight: 600; margin-bottom: 0;">CASE MANAGEMENT / FORENSICS</p>', unsafe_allow_html=True)
    st.title("Incident Manager")
    st.markdown("---")
    
    total = len(incidents)
    critical = len([i for i in incidents if i.get('severity', 0) >= 13])
    
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Active Investigations", total)
    m2.metric("Critical Escalations", critical, delta=f"{critical} High Priority", delta_color="inverse")
    m3.metric("Avg Severity", round(sum(i.get('severity', 0) for i in incidents)/total, 1) if total > 0 else 0)
    m4.metric("Status", "Operational")

# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():
    # 1. Acquire Data
    data = fetch_incident_data()
    incidents = data["incidents"]
    analysis_map = data["analysis_map"]
    
    render_summary_header(incidents)

    if not incidents:
        render_empty_state("No security incidents found", "Once the correlation engine groups alerts, cases will appear here.")
        return

    # 2. Case Selection Sidebar (Master-Detail View)
    st.sidebar.divider()
    st.sidebar.subheader("📂 Case Navigator")
    
    # Filtering Logic for Sidebar
    search_q = st.sidebar.text_input("Search Case ID", placeholder="INC-...")
    filtered_inc = incidents
    if search_q:
        filtered_inc = [i for i in incidents if search_q.lower() in i.get('incident_id', '').lower()]

    # Format Incident Labels for Dropdown
    # Supporting aliases for incident_id
    inc_options = {
        f"{i.get('incident_id', i.get('id'))} - {i.get('agent_name', 'Unknown')}": i 
        for i in filtered_inc
    }
    
    selected_label = st.sidebar.selectbox("Select Target Incident", options=list(inc_options.keys()))
    active_inc = inc_options[selected_label]
    active_sid = active_inc.get('incident_id', active_inc.get('id'))

    # 3. Main Case View
    st.subheader(f"Technical Case: {active_sid}")
    
    # --- ACTION TOOLBAR ---
    col_act1, col_act2, col_act3, col_act4 = st.columns(4)
    if col_act1.button("🤖 VIEW IN COPILOT", width="stretch", type="primary"):
        st.session_state.active_incident_id = active_sid
        st.switch_page("pages/4_🤖_SOC_Copilot.py")
 
    if col_act3.button("📄 GENERATE REPORT", width="stretch"):
        st.info("Report generation is being connected to the backend.")

    col_act4.button(
        "✅ RESOLVE CASE",
        width="stretch",
        disabled=True,
        help="Available in Version 3"
    )
    # --- FORENSIC TABS ---
    t_assess, t_time, t_ttp, t_docs = st.tabs([
        "📊 TECHNICAL ASSESSMENT", "🕒 ATTACK TIMELINE", "🎯 MITRE & IOCs", "📁 ARTIFACTS"
    ])

    with t_assess:
        c1, c2 = st.columns([1, 2.5])

        # -----------------------------
        # LEFT PANEL
        # -----------------------------
        with c1:
            sev_lvl = active_inc.get("severity", 0)

            render_risk_gauge(
                min(int(sev_lvl * 6.6), 100),
                "Incident Risk",
                key="incident_risk_gauge"
            )

            st.markdown("#### Host Context")

            st.metric("Agent",active_inc.get("agent_name", "N/A"))

            st.caption("Incident ID")
            st.code(active_inc.get("incident_id", active_inc.get("id", "N/A")))
        # -----------------------------
        # RIGHT PANEL
        # -----------------------------
        with c2:
            st.markdown("### AI Summary")

            report = analysis_map.get(active_sid)

            if report:
                    st.success(f"OLLAMA Verdict: {report.get('threat_level', 'Unknown').upper()}")

                    st.markdown(report.get("ai_response", "No summary available."))

                    st.caption(
                    f"Confidence: {report.get('confidence_score', 'N/A')} | "
                    f"Model: {report.get('model_name', 'Unknown')}"
                )
            else:
                st.info("No AI technical assessment has been generated yet.")
    with t_time:
        st.markdown("### Chronological Event Chain")
        # Access nested alerts if provided by backend, otherwise show summary
        alerts = active_inc.get('alerts', [])
        if alerts:
            # Transform alerts into the timeline widget format
            timeline_events = []
            for a in alerts[:15]:
                # Dynamic timestamp mapping
                ts = a.get('timestamp') or a.get('created_at', 'Unknown')
                timeline_events.append({
                    "timestamp": str(ts)[:19],
                    "action": a.get('description', 'Unknown Alert'),
                    "details": f"Rule: {a.get('rule_id')} | Severity: {a.get('severity')}"
                })
            render_incident_timeline(timeline_events)
        else:
            # Fallback display using incident boundaries
            st.markdown(f"**Incident Discovery:** {active_inc.get('start_time')}")
            st.markdown(f"**Last Activity:** {active_inc.get('end_time')}")
            st.info("Direct alert telemetry is available in the Security Monitor.")

    with t_ttp:
        col_m1, col_m2 = st.columns(2)

        with col_m1:
            st.markdown("### MITRE TTPs")

            mitre_ids = active_inc.get("mitre_ids", [])

            if mitre_ids:
                render_mitre_widget(mitre_ids)
            else:
                st.warning("No MITRE techniques mapped for this case.")

        with col_m2:
            st.markdown("### Evidence Indicators")

            iocs = active_inc.get("ioc_summary")

            if iocs:
                st.json(iocs)
            else:
                st.info("No network or file-based IOCs correlated.")
    with t_docs:
        st.markdown("### Incident Documentation")

        reports = api.get_reports()

        if not reports:
            st.info("No reports generated yet.")

        else:
            for report in reports:

                st.markdown(f"### 📄 {report['report_number']}")

                c1, c2, c3, c4 = st.columns([5,1,1,1])

                with c1:
                    st.markdown(f"📄 **{report['report_number']}**")

                with c2:
                    st.link_button(
                    "Markdown",
                    f"http://127.0.0.1:8001/api/v1/reports/download/{report['id']}/md"
                    )

                with c3:
                    st.link_button(
                    "PDF",
                    f"http://127.0.0.1:8001/api/v1/reports/download/{report['id']}/pdf"
                    )

                with c4:
                    st.link_button(
                    "JSON",
                    f"http://127.0.0.1:8001/api/v1/reports/download/{report['id']}/json"
                    )

            st.divider()
                
if __name__ == "__main__":
    main()
    