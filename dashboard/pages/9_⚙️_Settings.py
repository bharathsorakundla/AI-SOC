import streamlit as st
from streamlit_autorefresh import st_autorefresh

from api import SOCAPI
from auth import check_auth, logout, render_user_profile
from config import BASE_URL, FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav

st.set_page_config(
    page_title="AI-SOC | Settings",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "settings"

render_sidebar_nav("settings")
render_user_profile()

api = SOCAPI()

SETTINGS_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:2.75rem 1.95rem 1.25rem 1.95rem!important;}"
    "section[data-testid='stMain'] h1{"
    "margin:0!important;font-size:2.1rem!important;font-weight:750!important;"
    "letter-spacing:-0.02em!important;color:#f8fafc!important;line-height:1.15!important;}"
    ".settings-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.35rem 0;line-height:1.3;}"
    ".settings-title-row{display:flex;align-items:center;gap:0.7rem;margin:0 0 0.3rem 0;}"
    ".settings-subtitle{color:#94a3b8;font-size:0.9rem;margin:0 0 0.9rem 0;line-height:1.45;}"
    ".settings-subhead{display:flex;align-items:center;gap:0.45rem;font-size:1.04rem;"
    "font-weight:700;color:#f8fafc;margin-bottom:0.55rem;white-space:nowrap;}"
    ".status-card{background:rgba(15,23,42,0.78);border:1px solid #1e293b;"
    "border-left:3px solid #ef4444;border-radius:10px;padding:0.85rem 1.0rem;margin-bottom:0.6rem;}"
    ".status-card.ok{border-left-color:#22c55e;}"
    ".status-row{display:flex;align-items:center;gap:0.42rem;font-size:0.76rem;"
    "font-weight:700;letter-spacing:0.05em;margin-top:0.38rem;}"
    ".status-dot{width:8px;height:8px;border-radius:50%;display:inline-block;}"
    ".status-ok{color:#4ade80;}"
    ".status-ok .status-dot{background:#22c55e;}"
    ".status-err{color:#f87171;}"
    ".status-err .status-dot{background:#ef4444;}"
    "section[data-testid='stMain'] div.stButton > button,"
    "section[data-testid='stMain'] div.stLinkButton > a{"
    "white-space:nowrap!important;min-height:2.35rem!important;padding:0.4rem 0.9rem!important;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:1.0rem 1.15rem!important;}"
    "</style>"
)
st.markdown(SETTINGS_CSS, unsafe_allow_html=True)

REFRESH_OPTIONS = {
    "Off": 0,
    "1 minute": 60_000,
    "5 minutes": 300_000,
    "10 minutes": 600_000,
}

initial_interval = st.session_state.get(
    "refresh_interval",
    st.session_state.get("settings_refresh_interval", 300_000),
)
if initial_interval not in REFRESH_OPTIONS.values():
    initial_interval = 300_000

st.session_state["refresh_interval"] = initial_interval
st.session_state["settings_refresh_interval"] = initial_interval

current_refresh_label = next(
    (label for label, value in REFRESH_OPTIONS.items() if value == st.session_state["refresh_interval"]),
    "5 minutes",
)

if st.session_state["refresh_interval"] > 0:
    st_autorefresh(
        interval=st.session_state["refresh_interval"],
        key="settings_auto_refresh",
    )


def _subhead(icon_key: str, title: str):
    svg = icon_svg(icon_key, size=16, color="#60A5FA")
    st.markdown(f'<div class="settings-subhead">{svg}<span>{title}</span></div>', unsafe_allow_html=True)


def render_status_card(title: str, status_value: str, icon_key: str):
    status = str(status_value or "offline").strip().lower()
    healthy_states = {"online", "connected", "ready", "healthy"}
    is_healthy = status in healthy_states
    card_cls = "status-card ok" if is_healthy else "status-card"
    row_cls = "status-ok" if is_healthy else "status-err"
    svg = icon_svg(icon_key, size=15, color="#60A5FA")

    st.markdown(
        f'<div class="{card_cls}">'
        f'<div style="display:flex;align-items:center;gap:0.45rem;font-weight:700;color:#f8fafc;">'
        f'{svg}<span>{title}</span></div>'
        f'<div class="status-row {row_cls}"><span class="status-dot"></span><span>{status.upper()}</span></div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def main():
    st.markdown('<div class="settings-kicker">CONSOLE / CONFIGURATION</div>', unsafe_allow_html=True)
    title_svg = icon_svg("settings", size=26, color="#60A5FA")
    st.markdown(
        f'<div class="settings-title-row">{title_svg}<h1>AI-SOC Settings</h1></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="settings-subtitle">Live telemetry health checks, auto-refresh preferences, and session controls.</div>',
        unsafe_allow_html=True,
    )

    health_raw = api.get_health()
    health = health_raw if isinstance(health_raw, dict) else {}

    docs_url = f"{BASE_URL.split('/api/v1')[0].rstrip('/')}/docs"

    system_col, settings_col = st.columns([2.15, 1.05], gap="large")

    with system_col:
        with st.container(border=True):
            hdr_l, hdr_r = st.columns([3.2, 1.35], vertical_alignment="center")
            with hdr_l:
                _subhead("agents", "System Status")
            with hdr_r:
                if st.button("Check Now", use_container_width=True, key="settings_health_refresh"):
                    st.rerun()

            left, right = st.columns(2, gap="medium")
            with left:
                render_status_card("API Gateway", health.get("status", "offline"), "dashboard")
                render_status_card("Database", health.get("database", "offline"), "incidents")
            with right:
                render_status_card("AI Engine", health.get("ollama", "offline"), "copilot")
                render_status_card("Wazuh SIEM", health.get("wazuh", "offline"), "alerts")

    with settings_col:
        with st.container(border=True):
            _subhead("settings", "Application")
            selected_refresh = st.selectbox(
                "Auto-refresh",
                options=list(REFRESH_OPTIONS.keys()),
                index=list(REFRESH_OPTIONS.keys()).index(current_refresh_label),
            )
            new_interval = REFRESH_OPTIONS[selected_refresh]

            if new_interval != st.session_state["refresh_interval"]:
                st.session_state["refresh_interval"] = new_interval
                st.session_state["settings_refresh_interval"] = new_interval
                st.rerun()

            st.caption(f"Current interval: {selected_refresh}")
            st.link_button("API Docs (/docs)", url=docs_url, use_container_width=True)

    st.write("")
    with st.container(border=True):
        _subhead("user", "Account & Session")
        username = str(st.session_state.get("username") or "ADMIN").upper()

        user_col, role_col, state_col, logout_col = st.columns(
            [2.2, 1.2, 1.3, 1.2], vertical_alignment="center"
        )
        with user_col:
            st.markdown(f"**{username}**")
            st.caption("Authenticated operator")
        with role_col:
            st.markdown("**Role**")
            st.caption("Admin")
        with state_col:
            st.markdown("**Session**")
            st.caption("Active")
        with logout_col:
            if st.button("Logout", use_container_width=True, type="primary", key="settings_logout_btn"):
                logout()


if __name__ == "__main__":
    main()