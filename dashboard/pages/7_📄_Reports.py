import streamlit as st
import pandas as pd
import json
import logging
from datetime import datetime
import time

PAGE_START = time.perf_counter()
# Absolute imports from the dashboard structure
from config import PAGE_CONFIG, apply_enterprise_theme, ACCENT_BLUE, THEME_BORDER
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import (
    render_kpi_card,
    render_empty_state,
    loading_skeleton
)

# Logger Configuration
logger = logging.getLogger("SOC-Reports")

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(
    page_title="AI-SOC | Investigative Reports",
    page_icon="📄",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Apply Global Design System
apply_enterprise_theme()

# Security Gatekeeper
check_auth()
st.session_state["current_page"] = "reports"
# Sidebar Identity
render_user_profile()

# Initialize API Client
api = SOCAPI()

# =============================================================================
# DATA LOGIC: REPORT RETRIEVAL
# =============================================================================

def load_reports_metadata():
    """
    Retrieves all report records from the SQLite database via the API.
    """
    try:
        with st.spinner("Accessing Report Archive..."):
            reports = api.get_reports()
            if not reports:
                return pd.DataFrame()
            return pd.DataFrame(reports)
    except Exception as e:
        logger.error(f"Failed to load report metadata: {e}")
        return pd.DataFrame()

# =============================================================================
# UI COMPONENTS: DOCUMENT CENTER
# =============================================================================

def render_reports_header(df: pd.DataFrame):
    """Renders the top-level repository metrics."""
    st.markdown('<p style="color: #3b82f6; font-weight: 600; margin-bottom: 0;">FORENSIC DOCUMENTATION / ARTIFACTS</p>', unsafe_allow_html=True)
    st.title("Investigative Reports")
    st.markdown("---")
    
    if df.empty: return

    m1, m2, m3, m4 = st.columns(4)

    with m1:
        st.metric("Total Reports", len(df))

    with m2:
        latest_date = pd.to_datetime(df["created_at"]).max().strftime("%Y-%m-%d ")
        st.metric("Latest Generation", latest_date)

    with m3:
        st.metric("Storage Integrity", "SECURE")

    with m4:
        st.metric("Cluster Volume", "Reports/")
# =============================================================================
# MAIN INTERFACE: DOCUMENT MANAGER
# =============================================================================

def main():
    # 1. Fetch Metadata
    df = load_reports_metadata()
    
    # 2. Render Header
    render_reports_header(df)

    if df.empty:
        render_empty_state(
            "No investigative reports generated", 
            "Generate a technical assessment via the Incident Manager or SOC Copilot to populate this repository."
        )
        return

    # 3. Sidebar Filtering Logic
    st.sidebar.divider()
    st.sidebar.subheader("📂 Archive Filters")
    search_q = st.sidebar.text_input("Search Report Number", placeholder="REP-INC-...")
    sort_order = st.sidebar.selectbox("Sort Order", ["Newest First", "Oldest First"])
    
    # Process and Filter DataFrame
    df['created_at'] = pd.to_datetime(df['created_at'])
    ascending = True if sort_order == "Oldest First" else False
    df = df.sort_values('created_at', ascending=ascending)
        
    if search_q:
        df = df[df['report_number'].str.contains(search_q, case=False)]

    # 4. Main Layout: Master-Detail Repository
    col_list, col_viewer = st.columns([1, 2.2])

    with col_list:
        st.subheader("Document Index")
        
        # Display individual glassmorphic report cards in a scrollable container
        for _, row in df.iterrows():
            with st.container():
                st.markdown(f"""
                    <div class="soc-card" style="padding: 15px; margin-bottom: 10px; border-left: 3px solid {ACCENT_BLUE};">
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <span style="font-weight: 700; color: #f8fafc; font-size: 0.9rem;">{row['report_number']}</span>
                        </div>
                        <p style="margin: 5px 0; font-size: 0.75rem; color: #94a3b8;">Created: {row['created_at'].strftime('%Y-%m-%d %H:%M')}</p>
                    </div>
                """, unsafe_allow_html=True)
                
                # Use uniquely keyed buttons to trigger selection
                if st.button(f"👁️ PREVIEW {row['report_number']}", key=f"v_{row['id']}", width="stretch"):
                    st.session_state.selected_report_data = row.to_dict()

    with col_viewer:
        # Default to the first report if none selected
        if "selected_report_data" not in st.session_state:
            st.session_state.selected_report_data = df.iloc[0].to_dict()

        active_rep = st.session_state.selected_report_data
        
        st.subheader(f"Technical Preview: {active_rep['report_number']}")
        
        # --- ACTION TOOLBAR: DOWNLOAD CENTER ---
        t1, t2, t3 = st.columns(3)
        
        # Pre-fetch artifact buffers from the API
        with st.spinner("Synchronizing artifact buffers..."):
            pdf_bytes = api.download_report(active_rep['id'], "pdf")
            md_bytes = api.download_report(active_rep['id'], "md")
            json_bytes = api.download_report(active_rep['id'], "json")

        with t1:
            if pdf_bytes:
                st.download_button(
                    "📩 DOWNLOAD PDF", 
                    data=pdf_bytes, 
                    file_name=f"{active_rep['report_number']}.pdf", 
                    mime="application/pdf", 
                    width="stretch"
                )
            else:
                st.button("🚫 PDF UNAVAILABLE", disabled=True, use_container_width=True)

        with t2:
            if md_bytes:
                st.download_button(
                    "📝 DOWNLOAD MARKDOWN", 
                    data=md_bytes, 
                    file_name=f"{active_rep['report_number']}.md", 
                    mime="text/markdown", 
                    width="stretch"
                )
            else:
                st.button("🚫 MD UNAVAILABLE", disabled=True, use_container_width=True)

        with t3:
            if json_bytes:
                st.download_button(
                    "📦 DOWNLOAD JSON", 
                    data=json_bytes, 
                    file_name=f"{active_rep['report_number']}.json", 
                    mime="application/json", 
                    width="stretch"
                )
            else:
                st.button("🚫 JSON UNAVAILABLE", disabled=True, use_container_width=True)

        st.write("##")

        # --- VIEWER TABS ---
        t_markdown, t_schema, t_audit = st.tabs([
            "📄 CONTENT VIEW", "📊 SCHEMA INSPECTOR", "🛡️ AUDIT METADATA"
        ])
        
        with t_markdown:
            if md_bytes:
                with st.container(border=True):
                    st.markdown(md_bytes.decode("utf-8"))
            else:
                st.warning("Forensic content is not available for preview in Markdown format.")

        with t_schema:
            if json_bytes:
                try:
                    st.json(json.loads(json_bytes.decode('utf-8')))
                except Exception:
                    st.error("JSON formatting error. View raw bytes in the Download center.")
            else:
                st.info("Technical JSON schema not found for this artifact.")

        with t_audit:
            st.markdown(f"""
                <div class="soc-card">
                    <p><b>Database Reference:</b> <code>{active_rep['id']}</code></p>
                    <p><b>Associated Incident ID:</b> <code>{active_rep.get('incident_id', 'N/A')}</code></p>
                    <hr style="border-color: {THEME_BORDER};">
                    <p><b>Cluster Storage Pointers:</b></p>
                    <p style="font-size:0.8rem; margin:0;"><b>PDF Path:</b> <code>{active_rep.get('pdf_path', 'N/A')}</code></p>
                    <p style="font-size:0.8rem; margin:0;"><b>MD Path:</b> <code>{active_rep.get('md_path', 'N/A')}</code></p>
                    <p style="font-size:0.8rem; margin:0;"><b>JSON Path:</b> <code>{active_rep.get('json_path', 'N/A')}</code></p>
                    <hr style="border-color: {THEME_BORDER};">
                    <p style="font-size: 0.75rem; color: #64748b;">Report generated automatically by SOC Analysis Pipeline v2.0.</p>
                </div>
            """, unsafe_allow_html=True)

if __name__ == "__main__":
    main()
    st.caption(
    f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec"
    )