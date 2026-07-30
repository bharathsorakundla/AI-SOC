import streamlit as st
import time
from config import PAGE_CONFIG, apply_enterprise_theme, ACCENT_BLUE
import auth
from auth import login, render_user_profile
from api import SOCAPI

st.set_page_config(**PAGE_CONFIG)
apply_enterprise_theme()
api = SOCAPI()

if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False

if not st.session_state["authenticated"]:
    st.markdown("<style>[data-testid='stSidebar'] {display: none;}</style>", unsafe_allow_html=True)
    _, col2, _ = st.columns([1, 2, 1])
    with col2:
        st.markdown(
            f"""
            <div style="margin-top:40px; text-align:center;">
                <h1>
                    AI-SOC
                    <span style="color:{ACCENT_BLUE};">
                        ENTERPRISE
                    </span>
                </h1>
            </div>
        """,
        unsafe_allow_html=True,
    )
        st.subheader("Cyber Defense Login")
        with st.form("login_gate"):
            u = st.text_input("Username")
            p = st.text_input("Password", type="password")
            if st.form_submit_button("AUTHORIZE ACCESS", width="stretch"):
                if login(u, p):
                    st.success("Authorized")
                    time.sleep(0.5); st.rerun()
                else: st.error("Access Denied")
        st.markdown('</div>', unsafe_allow_html=True)
else:
    render_user_profile()
    st.title(f"Mission Briefing: Agent {st.session_state['username'].upper()}")
    st.info("System Ready. Select a module from the sidebar to begin investigation.")
    c1, c2, c3 = st.columns(3)
    if c1.button("📊 Dashboard", width="stretch"): st.switch_page("pages/1_📊_Dashboard.py")
    if c2.button("🚨 Live Alerts", width="stretch"): st.switch_page("pages/2_Live_Alerts.py")
    if c3.button("🤖 SOC Copilot", width="stretch"): st.switch_page("pages/4_🤖_SOC_Copilot.py")