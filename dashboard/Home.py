import time
import streamlit as st

from api import SOCAPI
from auth import login, render_user_profile, restore_authentication
from config import PAGE_CONFIG, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(**PAGE_CONFIG)
apply_enterprise_theme()

api = SOCAPI()

# =============================================================================
# ENTERPRISE SOC THEME
# =============================================================================

HOME_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:2.85rem 2.2rem 1.35rem 2.2rem!important;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlock']{gap:0.5rem!important;}"
    "section[data-testid='stMain'] h1{margin:0 0 0.35rem 0!important;font-size:2.35rem!important;line-height:1.12!important;"
    "font-weight:750!important;letter-spacing:-0.025em!important;color:#F8FAFC!important;}"
    ".home-kicker{color:#3B82F6;font-size:0.75rem;font-weight:700;letter-spacing:0.11em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.35rem 0;line-height:1.3;}"
    ".home-subtitle{color:#94A3B8;font-size:0.92rem;line-height:1.5;margin:0 0 1.2rem 0;}"
    ".section-label{color:#60A5FA;font-size:0.75rem;font-weight:750;letter-spacing:0.11em;"
    "text-transform:uppercase;margin:1.25rem 0 0.65rem 0;}"
    ".kpi-card{background:linear-gradient(180deg,rgba(16,24,40,0.95),rgba(11,17,30,0.98));"
    "border:1px solid #223047;border-left:3px solid #3B82F6;border-radius:12px;"
    "padding:1.15rem 1.35rem;min-height:118px;display:flex;flex-direction:column;justify-content:space-between;"
    "box-shadow:0 4px 16px rgba(0,0,0,0.22);}"
    ".kpi-label{font-size:0.72rem;color:#94A3B8;font-weight:700;letter-spacing:0.08em;"
    "text-transform:uppercase;}"
    ".kpi-value{font-size:2.25rem;font-weight:750;color:#F8FAFC;line-height:1.05;margin-top:0.55rem;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:linear-gradient(180deg,rgba(16,24,40,0.92),rgba(11,17,30,0.98))!important;"
    "border:1px solid #223047!important;border-radius:12px!important;"
    "padding:1.35rem 1.4rem!important;min-height:196px!important;"
    "box-shadow:0 4px 18px rgba(0,0,0,0.22);}"
    ".operation-title{display:flex;align-items:center;gap:0.55rem;color:#F8FAFC;"
    "font-size:1.15rem;font-weight:700;line-height:1.3;margin-bottom:0.4rem;}"
    ".operation-description{color:#94A3B8;font-size:0.88rem;line-height:1.5;"
    "min-height:54px;margin-bottom:1.05rem;}"
    "section[data-testid='stMain'] div.stButton > button{width:auto!important;min-width:155px;min-height:2.55rem!important;"
    "padding:0.45rem 1.15rem!important;border-radius:8px!important;border:1px solid #334155!important;"
    "background:#142038!important;color:#F1F5F9!important;font-size:0.85rem!important;"
    "font-weight:600!important;transition:all 0.15s ease;}"
    "section[data-testid='stMain'] div.stButton > button:hover{border-color:#4F8CFF!important;color:#FFFFFF!important;"
    "background:#1C2E52!important;}"
    ".login-box{max-width:500px;margin:68px auto 0 auto;min-height:unset!important;}"
    ".login-kicker{color:#3B82F6;font-size:0.72rem;font-weight:700;letter-spacing:0.14em;"
    "text-transform:uppercase;text-align:center;margin-bottom:0.35rem;}"
    ".login-sub{color:#94A3B8;font-size:0.88rem;text-align:center;margin:0 0 1.1rem 0;}"
    "</style>"
)

st.markdown(HOME_CSS, unsafe_allow_html=True)


def _render_kpi_card(label: str, value) -> None:
    st.markdown(
        f'<div class="kpi-card">'
        f'<div class="kpi-label">{label}</div>'
        f'<div class="kpi-value">{value}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )


# =============================================================================
# AUTHENTICATION STATE & RESTORE
# =============================================================================

if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False

if not st.session_state["authenticated"]:
    restore_authentication()

# =============================================================================
# LOGIN PAGE
# =============================================================================

if not st.session_state["authenticated"]:
    st.markdown(
        "<style>[data-testid='stSidebar']{display:none!important;}</style>",
        unsafe_allow_html=True,
    )

    st.markdown('<div class="login-box">', unsafe_allow_html=True)
    shield_svg = icon_svg("shield", size=28, color="#3B82F6")
    st.markdown(
        f'<div class="login-kicker">SECURITY OPERATIONS PORTAL</div>'
        f'<div style="display:flex;align-items:center;justify-content:center;gap:0.6rem;margin-bottom:0.35rem;">'
        f'{shield_svg}'
        f'<h1 style="margin:0!important;">AI-SOC <span style="color:#3B82F6;">CONSOLE</span></h1>'
        f'</div>'
        f'<div class="login-sub">Sign in with your operator credentials to access telemetry.</div>',
        unsafe_allow_html=True,
    )

    with st.form("login_gate"):
        username_input = st.text_input("Username", placeholder="Enter username", key="login_user")
        password_input = st.text_input("Password", type="password", placeholder="Enter password", key="login_pass")
        submitted = st.form_submit_button("AUTHORIZE ACCESS", use_container_width=True)

        if submitted:
            if not username_input or not password_input:
                st.warning("Enter both username and password.")
            elif login(username_input, password_input):
                st.success("Authorized — loading console...")
                time.sleep(0.35)
                st.rerun()
            else:
                st.error("Access Denied — invalid username or password.")

    st.markdown("</div>", unsafe_allow_html=True)

# =============================================================================
# AUTHENTICATED HOME PAGE
# =============================================================================

else:
    render_sidebar_nav("home")
    render_user_profile()

    username = str(st.session_state.get("username", "ADMIN")).upper()

    st.markdown(
        '<div class="home-kicker">AI-SOC / SECURITY OPERATIONS CENTER</div>',
        unsafe_allow_html=True,
    )
    st.title(f"Mission Briefing: Agent {username}")
    st.markdown(
        '<div class="home-subtitle">Enterprise security monitoring, detection and AI-assisted investigation.</div>',
        unsafe_allow_html=True,
    )

    st.markdown('<div class="section-label">SOC OPERATIONS SNAPSHOT</div>', unsafe_allow_html=True)

    metrics = api.get_metrics()
    if not isinstance(metrics, dict):
        metrics = {}

    alerts_count = metrics.get("alerts", 0)
    incidents_count = metrics.get("incidents", 0)
    analyses_count = metrics.get("analyses", 0)
    reports_count = metrics.get("reports", 0)

    metric_col1, metric_col2, metric_col3, metric_col4 = st.columns(4, gap="medium")
    with metric_col1:
        _render_kpi_card("SECURITY ALERTS", alerts_count)
    with metric_col2:
        _render_kpi_card("INCIDENTS", incidents_count)
    with metric_col3:
        _render_kpi_card("AI ANALYSES", analyses_count)
    with metric_col4:
        _render_kpi_card("REPORTS", reports_count)

    st.markdown('<div class="section-label">SECURITY OPERATIONS</div>', unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3, gap="medium")

    cards = [
        (
            "dashboard",
            "Security Dashboard",
            "Security posture, alert trends and infrastructure health.",
            "home_dashboard",
            "pages/1_📊_Dashboard.py",
            "Open Dashboard →",
        ),
        (
            "alerts",
            "Live Alerts",
            "Active detections, severity levels and endpoint events.",
            "home_alerts",
            "pages/2_Live_Alerts.py",
            "Investigate Alerts →",
        ),
        (
            "copilot",
            "SOC Copilot",
            "AI-assisted investigation of threats, alerts and incidents.",
            "home_copilot",
            "pages/4_🤖_SOC_Copilot.py",
            "Open SOC Copilot →",
        ),
    ]

    for col, (icon_key, title, desc, btn_key, target, cta) in zip([col1, col2, col3], cards):
        with col:
            with st.container(border=True):
                st.markdown(
                    f'<div class="operation-title">{icon_svg(icon_key, size=18, color="#60A5FA")}'
                    f'<span>{title}</span></div>',
                    unsafe_allow_html=True,
                )
                st.markdown(f'<div class="operation-description">{desc}</div>', unsafe_allow_html=True)
                if st.button(cta, key=btn_key):
                    st.switch_page(target)