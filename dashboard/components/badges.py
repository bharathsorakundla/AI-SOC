import streamlit as st
from dashboard.config import SEVERITY_COLORS, THEME_ACCENT, BORDER_COLOR

# =============================================================================
# STANDARDIZED PILL/BADGE COMPONENTS
# =============================================================================

def severity_chip(level: int):
    """
    Renders a high-density colored chip for Wazuh severity levels (0-15).
    """
    if level >= 13:
        color, label = SEVERITY_COLORS["CRITICAL"], "CRITICAL"
    elif level >= 10:
        color, label = SEVERITY_COLORS["HIGH"], "HIGH"
    elif level >= 7:
        color, label = SEVERITY_COLORS["MEDIUM"], "MEDIUM"
    elif level >= 4:
        color, label = SEVERITY_COLORS["LOW"], "LOW"
    else:
        color, label = SEVERITY_COLORS["INFO"], "INFO"

    st.markdown(f"""
        <span style="
            background: {color}15; 
            color: {color}; 
            border: 1px solid {color}40; 
            padding: 2px 10px; 
            border-radius: 4px; 
            font-size: 0.7rem; 
            font-weight: 800;
            letter-spacing: 0.05em;
            display: inline-block;
        ">
            {label} {level}
        </span>
    """, unsafe_allow_html=True)

def incident_status_badge(status: str):
    """
    Renders status indicators for Case Management lifecycle.
    Expected: 'Open', 'Investigating', 'Contained', 'Resolved'
    """
    status_map = {
        "OPEN": {"bg": "#ef4444", "text": "#ffffff"},
        "INVESTIGATING": {"bg": "#eab308", "text": "#000000"},
        "CONTAINED": {"bg": "#3b82f6", "text": "#ffffff"},
        "RESOLVED": {"bg": "#22c55e", "text": "#ffffff"},
    }
    
    normalized_status = status.upper()
    style = status_map.get(normalized_status, {"bg": "#334155", "text": "#f8fafc"})
    
    st.markdown(f"""
        <span style="
            background: {style['bg']}; 
            color: {style['text']}; 
            padding: 1px 8px; 
            border-radius: 3px; 
            font-size: 0.65rem; 
            font-weight: 700;
            text-transform: uppercase;
        ">
            {normalized_status}
        </span>
    """, unsafe_allow_html=True)

def risk_level_badge(risk_label: str):
    """
    Renders risk assessment badges for Threat Intelligence (IOCs).
    """
    risk_map = {
        "HIGH": "#ef4444",
        "MEDIUM": "#f97316",
        "LOW": "#22c55e",
        "UNKNOWN": "#94a3b8"
    }
    
    color = risk_map.get(risk_label.upper(), "#94a3b8")
    
    st.markdown(f"""
        <div style="display: flex; align-items: center; gap: 6px;">
            <div style="width: 8px; height: 8px; background: {color}; border-radius: 50%; box-shadow: 0 0 5px {color};"></div>
            <span style="color: {color}; font-size: 0.75rem; font-weight: 700;">{risk_label.upper()} RISK</span>
        </div>
    """, unsafe_allow_html=True)

def agent_health_badge(status: str):
    """
    Renders pulse badges for endpoint connectivity status.
    """
    is_online = status.lower() == "online"
    color = "#22c55e" if is_online else "#ef4444"
    bg = "rgba(34, 197, 94, 0.1)" if is_online else "rgba(239, 68, 68, 0.1)"
    
    st.markdown(f"""
        <div style="
            background: {bg}; 
            color: {color}; 
            border: 1px solid {color}30; 
            padding: 4px 12px; 
            border-radius: 20px; 
            font-size: 0.7rem; 
            font-weight: 700;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        ">
            <span style="width: 6px; height: 6px; background: {color}; border-radius: 50%;"></span>
            {status.upper()}
        </div>
    """, unsafe_allow_html=True)

def format_badge(fmt: str):
    """
    Renders file format indicators for the Reports repository.
    """
    colors = {
        "PDF": "#f87171",
        "MD": "#60a5fa",
        "JSON": "#fbbf24"
    }
    color = colors.get(fmt.upper(), "#94a3b8")
    
    st.markdown(f"""
        <span style="
            border: 1px solid {color}80; 
            color: {color}; 
            padding: 1px 6px; 
            border-radius: 4px; 
            font-size: 0.6rem; 
            font-weight: 600;
            font-family: 'JetBrains Mono', monospace;
        ">
            {fmt.upper()}
        </span>
    """, unsafe_allow_html=True)

def mitre_tactic_badge(tactic: str):
    """
    Renders tactical badges for the MITRE ATT&CK matrix view.
    """
    st.markdown(f"""
        <div style="
            background: rgba(59, 130, 246, 0.1); 
            border-left: 3px solid {THEME_ACCENT}; 
            padding: 4px 10px; 
            margin: 2px 0;
        ">
            <p style="margin:0; font-size:0.6rem; color:{THEME_ACCENT}; font-weight:700;">TACTIC</p>
            <p style="margin:0; font-size:0.75rem; color:#f8fafc; font-weight:500;">{tactic}</p>
        </div>
    """, unsafe_allow_html=True)