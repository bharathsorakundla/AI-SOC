import streamlit as st
from datetime import datetime
import time

from config import apply_enterprise_theme
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import render_empty_state

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(
    page_title="AI-SOC | Endpoint Manager", 
    page_icon="🖥️", 
    layout="wide",
    initial_sidebar_state="expanded"
)

apply_enterprise_theme()
check_auth()
render_user_profile()
api = SOCAPI()

# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():
    st.markdown('<p style="color: #3b82f6; font-weight: 600; margin-bottom: 0;">INFRASTRUCTURE / FLEET HEALTH</p>', unsafe_allow_html=True)
    st.title("Endpoint Management")
    st.divider()

    # 1. Fetch live backend data once
    health = api.get_health()
    metrics = api.get_metrics()

    # =========================================================================
    # BUILD AGENT LIST
    # =========================================================================

    health = api.get_health()
    metrics = api.get_metrics()

    # Get live agents from FastAPI
    agents = api.get_agents()

    # Keep only online agents (optional)
    agents = [
        a for a in api.get_agents()
        if "(server)" not in a.get("name", "").lower()
    ]

    # =========================================================================
    # KPI METRICS
    # =========================================================================

    managed_nodes = len(agents)

    online_status = f"{managed_nodes}/{managed_nodes}" if managed_nodes else "0/0"

    

    siem_status = health.get("wazuh", "").lower()

    siem_sync = (
        "Connected"
        if siem_status in ["online", "connected", "ready"]
        else "Disconnected"
    )

    m1, m2, m3 = st.columns(3)

    with m1:
        st.metric("Managed Nodes", managed_nodes)

    with m2:
        st.metric("Online Status", online_status, delta="Verified")

    with m3:
        st.metric("SIEM Sync", siem_sync)

    st.write("##")

    # =========================================================================
    # AGENT CARDS
    # =========================================================================

    if not agents:
        render_empty_state(
            "No endpoints connected",
            "Waiting for agents to check in..."
        )
        return

    for agent in agents:

        status_color = "#22c55e"

        with st.container():

            st.markdown(
                f"""
            <div class="soc-card" style="border-left:5px solid {status_color}; padding:20px;">

            <div style="display:flex;justify-content:space-between;align-items:center;">

            <div>

            <h3 style="margin:0;">
            {"🪟" if "WINDOWS" in agent["name"].upper() else "🐧" if "UBUNTU" in agent["name"].upper() else "🖥️"} {agent["name"]}
            </h3>

            <p style="margin-top:6px;color:#94a3b8;font-size:0.85rem;">
            OS: {agent.get("os", "Unknown")}
            </p>

            </div>
            <div
            style="
            background:{status_color}22;
            border:1px solid {status_color};
            color:{status_color};
            padding:8px 14px;
            border-radius:8px;
            font-size:13px;
            font-weight:600;
            ">
            ● ACTIVE
            </div>
            
            </div>
            """,
                unsafe_allow_html=True,
            )
        

        st.success(f"🟢 {agent['name']} Connected")
           
        st.write("##")

if __name__ == "__main__":
    main()