import streamlit as st

# =============================================================================
# ENTERPRISE DESIGN TOKENS
# =============================================================================

BASE_URL = "http://127.0.0.1:8001/api/v1"
BG_COLOR = "#0f172a"
CARD_BG = "rgba(17, 24, 39, 0.8)"
BORDER_COLOR = "#1e293b"
THEME_BORDER = "#1e293b"
ACCENT_BLUE = "#3b82f6"
THEME_ACCENT = "#3b82f6"

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#22c55e", "INFO": "#3b82f6"
}

PAGE_CONFIG = {
    "page_title": "AI-SOC Enterprise v2.0",
    "page_icon": "🛡️",
    "layout": "wide",
}

def apply_enterprise_theme():
    st.markdown(f"""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');
        .stApp {{ background-color: {BG_COLOR}; color: #f8fafc; font-family: 'Inter', sans-serif; }}
        [data-testid="stMetric"] {{ background: {CARD_BG}; border: 1px solid {BORDER_COLOR}; padding: 1rem; border-radius: 12px; }}
        .soc-card {{ background: {CARD_BG}; border: 1px solid {BORDER_COLOR}; padding: 20px; border-radius: 12px; margin-bottom: 15px; }}
        .critical-pulse {{ border: 1px solid #ef4444 !important; animation: pulse 2s infinite; }}
        @keyframes pulse {{ 0% {{ box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.4); }} 70% {{ box-shadow: 0 0 0 10px rgba(239, 68, 68, 0); }} 100% {{ box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }} }}
        .stButton>button {{ border-radius: 8px; font-weight: 600; }}
        </style>
    """, unsafe_allow_html=True)

def get_severity_info(level: int):
    if level >= 13: return "CRITICAL", SEVERITY_COLORS["CRITICAL"]
    if level >= 10: return "HIGH", SEVERITY_COLORS["HIGH"]
    if level >= 7: return "MEDIUM", SEVERITY_COLORS["MEDIUM"]
    if level >= 4: return "LOW", SEVERITY_COLORS["LOW"]
    return "INFO", SEVERITY_COLORS["INFO"]

def get_severity_label(level: int) -> str:
    return get_severity_info(level)[0]