import streamlit as st
from streamlit_autorefresh import st_autorefresh
from datetime import datetime
import time

PAGE_START = time.perf_counter()
from config import apply_enterprise_theme, THEME_ACCENT, BORDER_COLOR, PAGE_CONFIG
from auth import logout, check_auth, render_user_profile
from api import SOCAPI
from utils import render_kpi_card, render_live_sync_indicator

# Page Setup
st.set_page_config(page_title="AI-SOC | Settings", page_icon="⚙️", layout="wide")
apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "settings"
render_user_profile()
api = SOCAPI()

# --- REAL-TIME POLLING ENGINE ---
if "refresh_interval" not in st.session_state:
    st.session_state.refresh_interval = 30000 # 30s Default

# This automatically re-runs the script every X milliseconds
st_autorefresh(interval=st.session_state.refresh_interval, key="global_settings_refresh")
render_live_sync_indicator()

def render_status_pill(label: str, status_val: str):
    """Renders a dynamic status pill based on real backend data."""
    status_val = str(status_val).lower()
    is_active = status_val in ["online", "connected", "ready", "healthy"]
    color = "#22c55e" if is_active else "#ef4444"
    st.markdown(f"""
        <div style="display: flex; justify-content: space-between; align-items: center; padding: 12px; 
        background: rgba(30, 41, 59, 0.4); border-radius: 8px; border: 1px solid {BORDER_COLOR}; margin-bottom: 10px;">
            <span style="font-size: 0.85rem; color: #f8fafc; font-weight: 500;">{label}</span>
            <span style="color: {color}; font-size: 0.75rem; font-weight: 800;">● {status_val.upper()}</span>
        </div>
    """, unsafe_allow_html=True)

def main():
    st.title("⚙️ AI-SOC Settings")
    st.markdown("---")

    # 1. Acquire Real System Context
    health = api.get_health()
    user_info = api.get_me()

    col1, col2 = st.columns([2, 1])

    with col1:
        st.subheader("🖥️ Cluster Integrity")
        c_left, c_right = st.columns(2)
        with c_left:
            render_status_pill("API Gateway (FastAPI)", health.get("status", "offline"))
            render_status_pill("Persistence (SQLite)", health.get("database", "offline"))
        with c_right:
            render_status_pill("AI Core (Llama 3.2)", health.get("status", "offline"))
            render_status_pill("SIEM Core (Wazuh)", health.get("wazuh", "offline"))

        st.write("##")
        if user_info:
            st.subheader("👤 Current user")
            st.markdown(f"""<div class="soc-card"><h3>{user_info.get('username','').upper()}</h3>
            <p style="color:#94a3b8;">Role: {user_info.get('role','').capitalize()}</p></div>""", unsafe_allow_html=True)

    with col2:
        st.subheader("⚙️ Application Settings")
        # LINK SLIDER TO GLOBAL HEARTBEAT
        speed_map = {"10s": 10000, "30s": 30000, "1m": 60000}
        current_label = next(k for k,v in speed_map.items() if v == st.session_state.refresh_interval)
        
        selected_speed = st.select_slider("Live Update Frequency", options=list(speed_map.keys()), value=current_label)
        st.session_state.refresh_interval = speed_map[selected_speed]
        
        st.button("🔴 TERMINATE SESSION", on_click=logout, width="stretch")
        st.markdown('</div>', unsafe_allow_html=True)

if __name__ == "__main__":
    main()
    st.caption(
    f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec"
    )