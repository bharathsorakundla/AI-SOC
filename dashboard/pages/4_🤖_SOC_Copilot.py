import streamlit as st
from datetime import datetime
import time

PAGE_START = time.perf_counter()

# Absolute imports from the local dashboard folder
from api import SOCAPI
from config import apply_enterprise_theme, ACCENT_BLUE
from utils import render_attack_flow
from auth import check_auth

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(page_title="AI-SOC | Copilot", page_icon="🤖", layout="wide")
apply_enterprise_theme()

# Secure the route
from auth import check_auth, render_user_profile

check_auth()
render_user_profile()

api = SOCAPI()

# Initialize Chat History
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []

# =============================================================================
# SIDEBAR: CONTEXT GROUNDING
# =============================================================================
incidents = api.get_incidents()

with st.sidebar:
    st.divider()
    st.header("🎯 Target Context")
    if not incidents:
        st.warning("No incidents available for grounding.")
        active_inc_id = None
    else:
        inc_map = {f"{i['incident_id']} ({i['agent_name']})": i for i in incidents}
        selected_label = st.selectbox("Active Investigation", options=list(inc_map.keys()))
        active_inc = inc_map[selected_label]
        active_inc_id = active_inc['incident_id']
        
        # Context Summary Card
        st.markdown(f"""
            <div style="background: rgba(59, 130, 246, 0.05); border: 1px solid #1e293b; padding: 12px; border-radius: 8px; margin-top: 10px;">
                <p style="margin:0; font-size:0.7rem; color:#94a3b8;">ACTIVE CASE</p>
                <p style="margin:5px 0 0 0; font-size:0.85rem; font-weight:600;">{active_inc_id}</p>
                <p style="margin:0; font-size:0.75rem;">Severity: {active_inc['severity']} | Host: {active_inc['agent_name']}</p>
            </div>
        """, unsafe_allow_html=True)

    st.divider()
    if st.button("🗑️ Clear Conversation", width="stretch"):
        st.session_state.chat_history = []
        st.rerun()

# =============================================================================
# MAIN INTERFACE
# =============================================================================
st.title("🛡️ SOC Copilot")
st.caption("Investigative AI Assistant | Grounded in SIEM Telemetry")

# 1. Display Message History
for idx, message in enumerate(st.session_state.chat_history):
    with st.chat_message(message["role"]):
        st.markdown(message["content"])
        if message["role"] == "assistant":
            if st.button("📋 Copy", key=f"copy_{idx}"):
                st.toast("Copied to clipboard")

# 2. Quick Investigation Section (Two Rows)
st.write("##")
st.markdown("<p style='font-size: 0.8rem; font-weight: 700; color: #64748b;'>QUICK INVESTIGATION</p>", unsafe_allow_html=True)

# Define prompts
quick_actions = {
    "📋 Summarize Incident": "Provide a high-level summary of this incident based on the logs.",
    "🔍 What Happened?": "Explain the step-by-step sequence of events in this incident.",
    "⚠️ Risk Assessment": "What is the impact and risk level of this activity?",
    "🎯 MITRE Mapping": "Map this activity to the MITRE ATT&CK matrix and explain the techniques.",
    "🛡️ Containment Steps": "What are the immediate technical steps to contain this host?",
    "📈 Attack Timeline": "Generate a chronological timeline of the detected alerts.",
    "🌐 IOC Analysis": "Investigate the reputations of any IPs or hashes found in this case.",
    "🔎 Hunt Similar": "Suggest patterns I should search for to find related activity.",
    "📄 Executive Summary": "Provide a summary suitable for management reporting.",
    "💡 Root Cause": "What is the most likely technical root cause of these alerts?",
    "🧠 Explain Rule": "Explain why the specific Wazuh detection rules were triggered."
}

# Render Rows
row1_keys = list(quick_actions.keys())[:6]
row2_keys = list(quick_actions.keys())[6:]

r1 = st.columns(6)
for i, btn_label in enumerate(row1_keys):
    if r1[i].button(btn_label, width="stretch", key=f"qa_{i}"):
        st.session_state.injected_prompt = quick_actions[btn_label]

r2 = st.columns(len(row2_keys))
for i, btn_label in enumerate(row2_keys):
    if r2[i].button(btn_label, width="stretch", key=f"qa_r2_{i}"):
        st.session_state.injected_prompt = quick_actions[btn_label]

# 3. Chat Input Logic
user_input = st.chat_input("Ask Copilot about technical evidence...")

# Handle Button Click redirection
if st.session_state.get("injected_prompt"):
    user_input = st.session_state.injected_prompt
    st.session_state.injected_prompt = None

if user_input:
    if not active_inc_id:
        st.error("Select an active case in the sidebar to ground the Copilot.")
    else:
        # Display and Save User Message
        with st.chat_message("user"):
            st.markdown(user_input)
        st.session_state.chat_history.append({"role": "user", "content": user_input})

        # Assistant Response
        with st.chat_message("assistant"):
            with st.status("Analyzing Wazuh telemetry...", expanded=False) as status:
                st.write("Extracting incident context...")
                st.write("Correlating MITRE TTPs...")
                
                # Strip metadata for API history
                api_history = [{"role": m["role"], "content": m["content"]} for m in st.session_state.chat_history]
                
                ans = api.chat_with_ai(active_inc_id, user_input, api_history)
                
                if ans:
                    status.update(label="Analysis Complete", state="complete")
                    st.markdown(ans)
                    st.session_state.chat_history.append({"role": "assistant", "content": ans})
                    st.rerun()
                else:
                    status.update(label="Forensic Error", state="error")
                    st.error("The AI core failed to generate a response. Check backend connection.")

st.empty()
st.caption(
    f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec"
    )