import streamlit as st


# =============================================================================
# ENTERPRISE DESIGN TOKENS
# =============================================================================

BASE_URL = "http://192.168.56.1:8001/api/v1"

BG_COLOR = "#0f172a"
CARD_BG = "rgba(17, 24, 39, 0.8)"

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
# PAGE CONFIGURATION
# =============================================================================

PAGE_CONFIG = {
    "page_title": "AI-SOC Enterprise",
    "page_icon": "🛡️",
    "layout": "wide",
}


# =============================================================================
# ENTERPRISE THEME
# =============================================================================

def apply_enterprise_theme():

    st.markdown(
        f"""
        <style>

        /* ==============================================================
           GLOBAL APPLICATION
           ============================================================== */

        @import url(
            'https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap'
        );

        .stApp {{
            background-color: {BG_COLOR};
            color: #f8fafc;
            font-family: 'Inter', sans-serif;
        }}


        /* ==============================================================
           METRIC CARDS
           ============================================================== */

        [data-testid="stMetric"] {{
            background: {CARD_BG};
            border: 1px solid {BORDER_COLOR};
            padding: 1rem;
            border-radius: 12px;
        }}


        /* ==============================================================
           SOC CARDS
           ============================================================== */

        .soc-card {{
            background: {CARD_BG};
            border: 1px solid {BORDER_COLOR};
            padding: 20px;
            border-radius: 12px;
            margin-bottom: 15px;
        }}


        /* ==============================================================
           CRITICAL THREAT ANIMATION
           ============================================================== */

        .critical-pulse {{
            border: 1px solid #ef4444 !important;
            animation: pulse 2s infinite;
        }}

        @keyframes pulse {{

            0% {{
                box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.4);
            }}

            70% {{
                box-shadow: 0 0 0 10px rgba(239, 68, 68, 0);
            }}

            100% {{
                box-shadow: 0 0 0 0 rgba(239, 68, 68, 0);
            }}

        }}


        /* ==============================================================
           BUTTONS
           ============================================================== */

        .stButton > button {{
            border-radius: 8px;
            font-weight: 600;
        }}


        /* ==============================================================
           LOGIN INPUTS
           
           NORMAL  = SLATE
           FOCUS   = BLUE
           INVALID = SLATE
           ============================================================== */

        div[data-testid="stTextInput"] [data-baseweb="input"] {{
            background-color: #24262f !important;

            border: 1px solid #475569 !important;
            border-color: #475569 !important;

            border-radius: 8px !important;

            box-shadow: none !important;
            outline: none !important;
        }}


        /* Focused input */

        div[data-testid="stTextInput"] [data-baseweb="input"]:focus-within {{
            border: 1px solid {ACCENT_BLUE} !important;
            border-color: {ACCENT_BLUE} !important;

            box-shadow:
                0 0 0 1px {ACCENT_BLUE} !important;

            outline: none !important;
        }}


        /* Invalid input - DO NOT USE RED */

        div[data-testid="stTextInput"] [data-baseweb="input"]:has(
            input[aria-invalid="true"]
        ) {{

            background-color: #24262f !important;

            border: 1px solid #475569 !important;
            border-color: #475569 !important;

            box-shadow: none !important;
            outline: none !important;
        }}


        /* Invalid input while focused */

        div[data-testid="stTextInput"] [data-baseweb="input"]:has(
            input[aria-invalid="true"]
        ):focus-within {{

            border: 1px solid {ACCENT_BLUE} !important;
            border-color: {ACCENT_BLUE} !important;

            box-shadow:
                0 0 0 1px {ACCENT_BLUE} !important;

            outline: none !important;
        }}


        /* ==============================================================
           INPUT ELEMENT
           ============================================================== */

        div[data-testid="stTextInput"] input {{

            background: transparent !important;

            color: #f8fafc !important;

            border: none !important;

            outline: none !important;

            box-shadow: none !important;
        }}


        div[data-testid="stTextInput"] input:focus {{

            background: transparent !important;

            border: none !important;

            outline: none !important;

            box-shadow: none !important;
        }}


        /* ==============================================================
           PASSWORD INPUT
           ============================================================== */

        div[data-testid="stTextInput"] input[type="password"] {{

            background: transparent !important;

            color: #f8fafc !important;

            border: none !important;

            outline: none !important;

            box-shadow: none !important;
        }}


        /* ==============================================================
           LABELS
           ============================================================== */

        div[data-testid="stTextInput"] label {{

            color: #f8fafc !important;

            font-weight: 600;
        }}


        /* ==============================================================
           PLACEHOLDER
           ============================================================== */

        div[data-testid="stTextInput"] input::placeholder {{

            color: #64748b !important;

            opacity: 1 !important;
        }}


        /* ==============================================================
           FORM
           ============================================================== */

        div[data-testid="stForm"] {{

            border-color: {BORDER_COLOR} !important;

            border-radius: 10px !important;
        }}


        /* ==============================================================
           TEXT SELECTION
           ============================================================== */

        div[data-testid="stTextInput"] input::selection {{

            background-color: {ACCENT_BLUE} !important;

            color: white !important;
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


# =============================================================================
# SEVERITY LABEL
# =============================================================================

def get_severity_label(level: int) -> str:

    return get_severity_info(level)[0]