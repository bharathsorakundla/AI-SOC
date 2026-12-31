import streamlit as st

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav

st.set_page_config(
    page_title="AI-SOC | Copilot",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)
apply_enterprise_theme()

check_auth()
st.session_state["current_page"] = "copilot"

render_sidebar_nav("copilot")
render_user_profile()

api = SOCAPI()

COPILOT_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:3.35rem 2.1rem 1.4rem 2.1rem!important;}"
    "section[data-testid='stMain'] h1{"
    "margin:0!important;font-size:2.15rem!important;font-weight:750!important;"
    "letter-spacing:-0.02em!important;color:#f8fafc!important;line-height:1.15!important;}"
    ".copilot-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;margin:0 0 0.35rem 0;line-height:1.3;}"
    ".copilot-title-row{display:flex;align-items:center;gap:0.7rem;margin:0 0 0.35rem 0;}"
    ".copilot-subtitle{color:#94a3b8;font-size:0.9rem;margin:0 0 1.15rem 0;line-height:1.45;}"
    ".copilot-subhead{display:flex;align-items:center;gap:0.45rem;font-size:0.74rem;"
    "font-weight:700;letter-spacing:0.09em;color:#60a5fa;text-transform:uppercase;"
    "margin:0 0 0.75rem 0;padding-bottom:0.5rem;border-bottom:1px solid #1e293b;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:1.0rem 1.15rem!important;}"
    "section[data-testid='stMain'] div.stButton > button{"
    "border-radius:9px;border:1px solid #263449;background:rgba(15,23,42,0.95);"
    "color:#e2e8f0;font-size:0.83rem;font-weight:600;padding:0.62rem 0.85rem!important;"
    "text-align:center!important;justify-content:center!important;transition:all 0.15s ease;}"
    "section[data-testid='stMain'] div.stButton > button:hover{"
    "border-color:#3b82f6;color:#ffffff;background:rgba(30,58,138,0.35);}"
    ".msg-card{background:rgba(15,23,42,0.78);border:1px solid #1e293b;"
    "border-radius:11px;padding:0.95rem 1.15rem;margin-bottom:0.85rem;}"
    ".msg-card.assistant{background:rgba(15,23,42,0.96);border:1px solid #26364d;"
    "border-left:3px solid #3b82f6;}"
    ".msg-role{display:flex;align-items:center;gap:0.42rem;font-size:0.7rem;"
    "font-weight:700;letter-spacing:0.09em;color:#94a3b8;margin-bottom:0.55rem;}"
    ".msg-role.assistant{color:#60a5fa;}"
    ".msg-body{color:#e2e8f0;font-size:0.9rem;line-height:1.58;}"
    ".msg-body h1,.msg-body h2,.msg-body h3{font-size:1.02rem!important;color:#f8fafc!important;"
    "margin:0.85rem 0 0.35rem 0!important;}"
    ".msg-body ul{margin:0.25rem 0 0.55rem 1.15rem;}"
    ".case-pill{font-family:JetBrains Mono,Consolas,monospace;font-size:0.75rem;"
    "color:#93c5fd;background:rgba(30,58,138,0.35);border:1px solid rgba(59,130,246,0.35);"
    "padding:0.18rem 0.55rem;border-radius:999px;font-weight:600;text-transform:none;}"
    "section[data-testid='stSidebar'] [data-testid='stSidebarUserContent']{"
    "padding-top:0.5rem!important;padding-bottom:1.25rem!important;}"
    "</style>"
)
st.markdown(COPILOT_CSS, unsafe_allow_html=True)

if "chat_history" not in st.session_state:
    st.session_state.chat_history = []


@st.cache_data(ttl=30, show_spinner=False)
def load_incidents():
    try:
        data = api.get_incidents()
        return data if isinstance(data, list) else []
    except Exception:
        return []


incidents = load_incidents()
active_inc_id = None
active_inc = None

st.markdown('<div class="copilot-kicker">INVESTIGATION / AI TELEMETRY</div>', unsafe_allow_html=True)
title_svg = icon_svg("copilot", size=26, color="#60A5FA")
st.markdown(
    f'<div class="copilot-title-row">{title_svg}<h1>SOC Copilot</h1></div>',
    unsafe_allow_html=True,
)
st.markdown(
    '<div class="copilot-subtitle">Grounded in SIEM telemetry for the selected incident.</div>',
    unsafe_allow_html=True,
)

with st.container(border=True):
    ctx_col, ref_col, clr_col = st.columns([4.2, 0.9, 0.9], gap="small", vertical_alignment="center")
    with ctx_col:
        if not incidents:
            st.caption("No incidents available.")
        else:
            labels = [
                f"{inc.get('incident_id', inc.get('id', 'UNKNOWN'))} | Sev {inc.get('severity', 'N/A')} | {inc.get('agent_name', 'Unknown')}"
                for inc in incidents
            ]
            inc_map = {label: inc for label, inc in zip(labels, incidents)}

            preferred_id = st.session_state.get("active_incident_id")
            default_idx = 0
            if preferred_id:
                for idx, inc in enumerate(incidents):
                    if str(inc.get("incident_id") or inc.get("id")) == str(preferred_id):
                        default_idx = idx
                        break

            selected_label = st.selectbox(
                "Active Investigation",
                options=labels,
                index=default_idx,
                label_visibility="collapsed",
            )
            active_inc = inc_map[selected_label]
            active_inc_id = active_inc.get("incident_id") or active_inc.get("id")
            st.session_state.active_incident_id = active_inc_id
    with ref_col:
        if st.button("Refresh", key="copilot_refresh_cases", use_container_width=True):
            load_incidents.clear()
            st.rerun()
    with clr_col:
        if st.button("Clear", key="copilot_clear_chat", use_container_width=True):
            st.session_state.chat_history = []
            st.session_state.pop("pending_copilot_question", None)
            st.rerun()

st.write("")

quick_actions = [
    ("Summarize Incident", "Provide a concise summary of this incident based on the logs."),
    ("What Happened?", "Explain the step-by-step sequence of events in this incident."),
    ("MITRE Mapping", "Map this activity to MITRE ATT&CK techniques and explain why."),
    ("Containment Steps", "List immediate technical containment steps for this host."),
    ("IOC Analysis", "Check reputations and risk of IPs, domains, or hashes in this case."),
    ("Root Cause", "Identify the most likely technical root cause."),
]

left_col, right_col = st.columns([1.0, 2.7], gap="large")

with left_col:
    with st.container(border=True):
        qa_svg = icon_svg("search", size=14, color="#60A5FA")
        st.markdown(
            f'<div class="copilot-subhead">{qa_svg}<span>Quick Prompts</span></div>',
            unsafe_allow_html=True,
        )
        for i, (btn_label, prompt_text) in enumerate(quick_actions):
            if st.button(btn_label, key=f"qa_{i}", use_container_width=True):
                st.session_state.pending_copilot_question = prompt_text

with right_col:
    with st.container(border=True):
        header_badge = (
            f'<span class="case-pill">Case {active_inc_id} · Sev {active_inc.get("severity", "N/A")} · {active_inc.get("agent_name", "Unknown")}</span>'
            if active_inc
            else '<span class="case-pill">No Case Selected</span>'
        )
        st.markdown(
            f'<div class="copilot-subhead"><span>Investigation Thread</span>'
            f'<span style="margin-left:auto;">{header_badge}</span></div>',
            unsafe_allow_html=True,
        )

        if not st.session_state.chat_history:
            st.info("Pick a prompt on the left or ask a question below to analyze the active case.")
        else:
            for idx, message in enumerate(st.session_state.chat_history):
                is_ai = message["role"] == "assistant"
                role_icon = "copilot" if is_ai else "user"
                role_color = "#60A5FA" if is_ai else "#94A3B8"
                card_cls = "msg-card assistant" if is_ai else "msg-card"
                badge_svg = icon_svg(role_icon, size=13, color=role_color)

                st.markdown(
                    f'<div class="{card_cls}">'
                    f'<div class="msg-role {"assistant" if is_ai else ""}">{badge_svg}<span>{message["role"].upper()}</span></div>'
                    f'<div class="msg-body">{message["content"]}</div>'
                    f"</div>",
                    unsafe_allow_html=True,
                )

                if is_ai:
                    with st.expander("Copy Markdown", key=f"copy_md_{idx}", expanded=False):
                        st.code(message["content"], language="markdown")

chat_prompt = st.chat_input("Ask Copilot about technical evidence...")
user_input = chat_prompt or st.session_state.pop("pending_copilot_question", None)

if user_input:
    if not active_inc_id:
        st.error("Select a case above to ground the Copilot.")
    else:
        api_history = [
            {"role": m["role"], "content": m["content"]}
            for m in st.session_state.chat_history
        ]
        st.session_state.chat_history.append({"role": "user", "content": user_input})

        with st.spinner("Analyzing Wazuh telemetry..."):
            ans = api.chat_with_ai(active_inc_id, user_input, api_history)

        if ans and not str(ans).startswith("Error:"):
            st.session_state.chat_history.append({"role": "assistant", "content": ans})
            st.rerun()
        else:
            st.error(
                ans or "The AI core failed to generate a response. Check backend connection."
            )