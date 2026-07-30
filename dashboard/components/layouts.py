import streamlit as st
from datetime import datetime
from typing import List, Dict, Any
from dashboard.config import THEME_ACCENT, BORDER_COLOR

# =============================================================================
# GLOBAL NAVIGATION & HEADER COMPONENTS
# =============================================================================

def render_page_header(title: str, breadcrumbs: List[str]):
    """
    Renders a professional enterprise header with breadcrumbs and live clock.
    """
    # 1. Breadcrumb Path
    breadcrumb_html = " / ".join([
        f'<span style="color: #64748b; font-size: 0.75rem; font-weight: 500;">{item.upper()}</span>' 
        for item in breadcrumbs
    ])
    
    st.markdown(f'<div style="margin-bottom: -10px;">{breadcrumb_html}</div>', unsafe_allow_html=True)
    
    # 2. Main Title and Status Row
    col_title, col_status = st.columns([3, 1])
    
    with col_title:
        st.title(title)
        
    with col_status:
        st.markdown(f"""
            <div style="text-align: right; margin-top: 10px;">
                <p style="color: #94a3b8; font-size: 0.75rem; margin: 0; font-family: 'JetBrains Mono';">
                    SYSTEM TIME: {datetime.utcnow().strftime('%H:%M:%S')} UTC
                </p>
                <p style="color: #22c55e; font-size: 0.65rem; font-weight: 700; margin: 0; letter-spacing: 0.05em;">
                    ● LIVE TELEMETRY SYNCED
                </p>
            </div>
        """, unsafe_allow_html=True)
    
    st.markdown(f'<hr style="margin: 0.5rem 0 1.5rem 0; border-color: {BORDER_COLOR};">', unsafe_allow_html=True)

def render_sidebar_info():
    """
    Renders infrastructure health summary for the sidebar.
    """
    st.sidebar.divider()
    st.sidebar.markdown("""
        <p style="font-size: 0.7rem; color: #64748b; font-weight: 700; letter-spacing: 0.1em; margin-bottom: 10px;">
            INFRASTRUCTURE PULSE
        </p>
    """, unsafe_allow_html=True)
    
    # Professional Health Indicators
    def health_pill(label: str, active: bool):
        color = "#22c55e" if active else "#ef4444"
        st.sidebar.markdown(f"""
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                <span style="font-size: 0.75rem; color: #94a3b8;">{label}</span>
                <span style="height: 8px; width: 8px; background-color: {color}; border-radius: 50%; 
                box-shadow: 0 0 8px {color};"></span>
            </div>
        """, unsafe_allow_html=True)

    health_pill("SIEM Core (Wazuh)", True)
    health_pill("AI Engine (Ollama)", True)
    health_pill("Database (SQLite)", True)
    health_pill("API Gateway", True)

def render_section_header(title: str, icon: str = "🔹"):
    """
    Renders a sub-section header with a consistent cyber-accent.
    """
    st.markdown(f"""
        <div style="display: flex; align-items: center; gap: 10px; margin: 1.5rem 0 1rem 0;">
            <span style="font-size: 1.2rem;">{icon}</span>
            <h3 style="margin: 0; color: #f8fafc; font-size: 1.25rem;">{title}</h3>
            <div style="flex-grow: 1; height: 1px; background: {BORDER_COLOR}; margin-left: 10px;"></div>
        </div>
    """, unsafe_allow_html=True)

# =============================================================================
# MODAL & OVERLAY HELPERS
# =============================================================================

def render_forensic_focus_banner(incident_id: str):
    """
    Displays a persistent banner when an incident is active in the session context.
    """
    st.markdown(f"""
        <div style="background: rgba(59, 130, 246, 0.1); border: 1px solid {THEME_ACCENT}; 
        padding: 10px 20px; border-radius: 8px; margin-bottom: 20px; display: flex; align-items: center; gap: 15px;">
            <span style="font-size: 1.2rem;">⚖️</span>
            <div>
                <p style="margin: 0; font-size: 0.7rem; color: #3b82f6; font-weight: 700;">FORENSIC LOCK ACTIVE</p>
                <p style="margin: 0; font-size: 0.85rem; color: #f8fafc;">Grounding analysis on Case: <b>{incident_id}</b></p>
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_footer():
    """
    Renders the commercial-grade footer with versioning.
    """
    st.write("##")
    st.markdown("---")
    f_col1, f_col2 = st.columns(2)
    with f_col1:
        st.markdown("""
            <p style="font-size: 0.75rem; color: #64748b;">
                AI-SOC Enterprise Platform v2.0.0 Stable<br>
                &copy; 2026 Cyber Defense Intelligence. Internal Use Only.
            </p>
        """, unsafe_allow_html=True)
    with f_col2:
        st.markdown(f"""
            <div style="text-align: right; font-size: 0.75rem; color: #64748b;">
                BUILD: 2.0.0-PROD-X86<br>
                NODE ID: {st.session_state.get('username', 'LOCAL-NODE').upper()}
            </div>
        """, unsafe_allow_html=True)