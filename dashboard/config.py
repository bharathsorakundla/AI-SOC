import base64
import os
import streamlit as st

# =============================================================================
# ENTERPRISE DESIGN TOKENS
# =============================================================================

BASE_URL = os.getenv(
    "AI_SOC_API_BASE_URL",
    "http://127.0.0.1:8001/api/v1",
)

BG_COLOR = "#0f172a"
CARD_BG = "rgba(17, 24, 39, 0.85)"

BORDER_COLOR = "#1e293b"
THEME_BORDER = "#1e293b"

ACCENT_BLUE = "#3b82f6"
THEME_ACCENT = "#3b82f6"

# =============================================================================
# SEVERITY COLORS
# =============================================================================

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#22c55e",
    "INFO": "#3b82f6",
}

# =============================================================================
# SVG FAVICON / PAGE CONFIGURATION
# =============================================================================

_SHIELD_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" '
    'fill="none" stroke="#3b82f6" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
    "</svg>"
)

FAVICON_DATA_URI = (
    "data:image/svg+xml;base64,"
    + base64.b64encode(_SHIELD_SVG.encode("utf-8")).decode("ascii")
)

PAGE_CONFIG = {
    "page_title": "AI-SOC | Console",
    "page_icon": FAVICON_DATA_URI,
    "layout": "wide",
}

# =============================================================================
# ENTERPRISE THEME
# =============================================================================

def apply_enterprise_theme():
    st.markdown(
        f"""
        <style>
        @import url(
            'https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap'
        );

        .stApp {{
            background-color: {BG_COLOR};
            color: #f8fafc;
            font-family: 'Inter', sans-serif;
        }}

        [data-testid="stMetric"] {{
            background: {CARD_BG};
            border: 1px solid {BORDER_COLOR};
            padding: 1rem;
            border-radius: 12px;
        }}

        .soc-card {{
            background: {CARD_BG};
            border: 1px solid {BORDER_COLOR};
            padding: 20px;
            border-radius: 12px;
            margin-bottom: 15px;
        }}

        .critical-pulse {{
            border: 1px solid #ef4444 !important;
            animation: pulse 2s infinite;
        }}

        @keyframes pulse {{
            0% {{ box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.4); }}
            70% {{ box-shadow: 0 0 0 10px rgba(239, 68, 68, 0); }}
            100% {{ box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }}
        }}

        section[data-testid="stMain"] .stButton > button,
        section[data-testid="stMain"] [data-testid="stFormSubmitButton"] > button {{
            border-radius: 9px !important;
            font-weight: 600 !important;
            border: 1px solid #334155 !important;
            background: linear-gradient(180deg, #172540 0%, #111827 100%) !important;
            color: #f8fafc !important;
            min-height: 2.75rem !important;
            letter-spacing: 0.03em !important;
            transition: all 0.15s ease !important;
        }}

        section[data-testid="stMain"] .stButton > button:hover,
        section[data-testid="stMain"] [data-testid="stFormSubmitButton"] > button:hover {{
            border-color: {ACCENT_BLUE} !important;
            background: linear-gradient(180deg, #1e3a8a 0%, #172540 100%) !important;
            color: #ffffff !important;
        }}

        /* Normal typing / focus: blue (never red around inputs) */
        div[data-testid="stTextInput"] [data-baseweb="base-input"],
        div[data-testid="stTextInput"] [data-baseweb="input"],
        div[data-testid="stTextInput"] div[data-baseweb="input"] {{
            background-color: #141e30 !important;
            border: 1px solid #334155 !important;
            border-radius: 9px !important;
            box-shadow: none !important;
            outline: none !important;
        }}

        div[data-testid="stTextInput"] [data-baseweb="base-input"]:focus-within,
        div[data-testid="stTextInput"] [data-baseweb="input"]:focus-within,
        div[data-testid="stTextInput"] [data-baseweb="input"][aria-invalid="true"],
        div[data-testid="stTextInput"] [data-baseweb="input"][aria-invalid="true"]:focus-within {{
            border-color: {ACCENT_BLUE} !important;
            box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.28) !important;
            outline: none !important;
        }}

        div[data-testid="stTextInput"] input,
        div[data-testid="stTextInput"] input:focus,
        div[data-testid="stTextInput"] input[aria-invalid="true"],
        div[data-testid="stTextInput"] input[type="password"] {{
            background: transparent !important;
            color: #f8fafc !important;
            border: none !important;
            outline: none !important;
            box-shadow: none !important;
        }}

        div[data-testid="stTextInput"] [data-testid="InputInstructions"] {{
            color: #94a3b8 !important;
        }}

        div[data-testid="stTextInput"] label {{
            color: #e2e8f0 !important;
            font-weight: 600 !important;
        }}

        div[data-testid="stTextInput"] input::placeholder {{
            color: #64748b !important;
            opacity: 1 !important;
        }}

        div[data-testid="stForm"] {{
            background: linear-gradient(180deg, rgba(15, 23, 42, 0.96), rgba(10, 16, 29, 0.98)) !important;
            border: 1px solid {BORDER_COLOR} !important;
            border-radius: 14px !important;
            padding: 1.5rem 1.6rem !important;
            box-shadow: 0 14px 36px rgba(0, 0, 0, 0.38) !important;
        }}

        div[data-testid="stTextInput"] input::selection {{
            background-color: {ACCENT_BLUE} !important;
            color: white !important;
        }}

        /* Prevent empty custom components (like CookieController) from drawing stray boxes */
        iframe[title*="cookie"],
        iframe[src*="cookie"],
        div[data-testid="stCustomComponentV1"]:empty {{
            display: none !important;
            height: 0 !important;
            min-height: 0 !important;
            border: none !important;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )

# =============================================================================
# SEVERITY INFORMATION
# =============================================================================

def get_severity_info(level: int):
    if level >= 13:
        return "CRITICAL", SEVERITY_COLORS["CRITICAL"]
    if level >= 10:
        return "HIGH", SEVERITY_COLORS["HIGH"]
    if level >= 7:
        return "MEDIUM", SEVERITY_COLORS["MEDIUM"]
    if level >= 4:
        return "LOW", SEVERITY_COLORS["LOW"]
    return "INFO", SEVERITY_COLORS["INFO"]

def get_severity_label(level: int) -> str:
    return get_severity_info(level)[0]