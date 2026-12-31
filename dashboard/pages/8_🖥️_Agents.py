import logging
import time
import streamlit as st

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav

logger = logging.getLogger("SOC-Agents")
PAGE_START = time.perf_counter()

st.set_page_config(
    page_title="AI-SOC | Agents",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "agents"

render_sidebar_nav("agents")
render_user_profile()

api = SOCAPI()

AGENTS_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:3.2rem 1.95rem 1.25rem 1.95rem!important;}"
    "section[data-testid='stMain'] h1{"
    "margin:0!important;font-size:2.1rem!important;font-weight:750!important;"
    "letter-spacing:-0.02em!important;color:#f8fafc!important;line-height:1.15!important;}"
    ".agents-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.35rem 0;line-height:1.3;}"
    ".agents-title-row{display:flex;align-items:center;gap:0.7rem;margin:0 0 0.3rem 0;}"
    ".agents-subtitle{color:#94a3b8;font-size:0.9rem;margin:0 0 0.85rem 0;line-height:1.45;}"
    ".agents-subhead{display:flex;align-items:center;gap:0.45rem;font-size:1.04rem;"
    "font-weight:700;color:#f8fafc;margin-bottom:0.2rem;}"
    ".kpi-card{background:linear-gradient(180deg,rgba(15,23,42,0.96),rgba(10,16,29,0.98));"
    "border:1px solid #1e293b;border-left:3px solid #3b82f6;border-radius:10px;"
    "padding:0.85rem 1.05rem;min-height:82px;display:flex;flex-direction:column;justify-content:space-between;}"
    ".kpi-card.online{border-left-color:#22c55e;}"
    ".kpi-card.endpoint{border-left-color:#60a5fa;}"
    ".kpi-card.server{border-left-color:#a855f7;}"
    ".kpi-num{color:#f8fafc;font-size:1.75rem;font-weight:750;line-height:1.1;margin-top:0.2rem;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:0.95rem 1.1rem!important;margin-bottom:0.75rem!important;}"
    ".agent-name-row{display:flex;align-items:center;gap:0.45rem;color:#f8fafc;"
    "font-size:0.98rem;font-weight:700;line-height:1.25;overflow-wrap:anywhere;}"
    ".agent-id{color:#94a3b8;font-size:0.74rem;margin-top:0.25rem;"
    "font-family:JetBrains Mono,Consolas,monospace;}"
    ".status-pill{display:inline-flex;align-items:center;gap:0.35rem;padding:0.24rem 0.65rem;"
    "border-radius:999px;font-size:0.71rem;font-weight:700;white-space:nowrap;}"
    ".status-dot{width:7px;height:7px;border-radius:50%;display:inline-block;}"
    ".status-online{color:#4ade80;background:rgba(74,222,128,0.12);border:1px solid rgba(74,222,128,0.35);}"
    ".status-online .status-dot{background:#22c55e;}"
    ".status-offline{color:#f87171;background:rgba(248,113,113,0.12);border:1px solid rgba(248,113,113,0.35);}"
    ".status-offline .status-dot{background:#ef4444;}"
    ".status-never{color:#fbbf24;background:rgba(251,191,36,0.12);border:1px solid rgba(251,191,36,0.35);}"
    ".status-never .status-dot{background:#f59e0b;}"
    ".detail-label{color:#64748b;font-size:0.66rem;font-weight:700;letter-spacing:0.07em;"
    "text-transform:uppercase;margin-bottom:0.22rem;}"
    ".detail-value{color:#f8fafc;font-size:0.84rem;font-weight:600;overflow-wrap:anywhere;}"
    ".detail-type{color:#60a5fa;}"
    ".agents-note{color:#94a3b8;font-size:0.8rem;margin-top:0.65rem;}"
    ".backend-error{border:1px solid #7f1d1d;border-radius:10px;padding:0.9rem 1.05rem;"
    "background:rgba(127,29,29,0.14);color:#fca5a5;font-size:0.85rem;}"
    "</style>"
)
st.markdown(AGENTS_CSS, unsafe_allow_html=True)


@st.cache_data(ttl=15, show_spinner=False)
def load_agents():
    try:
        result = api.get_agents()
        return [] if result is None else result
    except Exception as exc:
        logger.error("Failed to retrieve Wazuh agent inventory: %s", exc, exc_info=True)
        return None


def normalize_agent(agent: dict) -> dict:
    name = str(agent.get("name") or "Unknown Agent")
    agent_id = str(agent.get("id") or "N/A")
    role = str(agent.get("role") or "").lower()
    os_name = str(agent.get("os") or "").strip()
    status = str(agent.get("status") or "offline").lower()

    if agent_id == "000" or "soc-server" in name.lower() or "server" in role:
        agent_type = "SERVER"
        if not os_name or os_name.lower() == "unknown":
            os_name = "Ubuntu Server"
    else:
        agent_type = "ENDPOINT"
        if not os_name or os_name.lower() == "unknown":
            if "windows" in name.lower():
                os_name = "Windows"
            elif "ubuntu" in name.lower():
                os_name = "Ubuntu"
            else:
                os_name = "Unknown"

    if status in {"online", "active", "connected"}:
        status_text, status_class = "ONLINE", "status-online"
    elif status in {"never_connected", "never connected"}:
        status_text, status_class = "NEVER CONNECTED", "status-never"
    else:
        status_text, status_class = "OFFLINE", "status-offline"

    return {
        "name": name,
        "id": agent_id,
        "type": agent_type,
        "os": os_name,
        "ip": str(agent.get("ip") or "N/A"),
        "status": status_text,
        "status_class": status_class,
    }


def render_kpi(label: str, value: int, variant: str = ""):
    cls = f"kpi-card {variant}".strip()
    st.markdown(
        f'<div class="{cls}"><div class="detail-label">{label}</div>'
        f'<div class="kpi-num">{value}</div></div>',
        unsafe_allow_html=True,
    )


def render_agent_card(agent: dict):
    icon_key = "shield" if agent["type"] == "SERVER" else "agents"
    card_svg = icon_svg(icon_key, size=16, color="#60A5FA")

    with st.container(border=True):
        name_col, status_col = st.columns([2.6, 1.4], gap="small", vertical_alignment="center")
        with name_col:
            st.markdown(
                f'<div class="agent-name-row">{card_svg}<span>{agent["name"]}</span></div>',
                unsafe_allow_html=True,
            )
            st.markdown(f'<div class="agent-id">ID: {agent["id"]}</div>', unsafe_allow_html=True)
        with status_col:
            st.markdown(
                f'<div style="text-align:right;"><span class="status-pill {agent["status_class"]}">'
                f'<span class="status-dot"></span>{agent["status"]}</span></div>',
                unsafe_allow_html=True,
            )

        st.divider()

        type_col, os_col, ip_col = st.columns([1.0, 1.7, 1.0], gap="small")
        with type_col:
            st.markdown('<div class="detail-label">Type</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="detail-value detail-type">{agent["type"]}</div>', unsafe_allow_html=True)
        with os_col:
            st.markdown('<div class="detail-label">OS</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="detail-value">{agent["os"]}</div>', unsafe_allow_html=True)
        with ip_col:
            st.markdown('<div class="detail-label">IP</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="detail-value">{agent["ip"]}</div>', unsafe_allow_html=True)


def main():
    st.markdown(
        '<div class="agents-kicker">SECURITY MONITORING / ENDPOINT INVENTORY</div>',
        unsafe_allow_html=True,
    )
    title_svg = icon_svg("agents", size=26, color="#60A5FA")
    st.markdown(
        f'<div class="agents-title-row">{title_svg}<h1>Monitored Agents</h1></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="agents-subtitle">Wazuh agent inventory, operating systems, and connection status.</div>',
        unsafe_allow_html=True,
    )

    agents_raw = load_agents()
    if agents_raw is None:
        st.markdown(
            '<div class="backend-error"><strong>Unable to retrieve Wazuh agent inventory.</strong><br>'
            "The FastAPI/Wazuh agent query did not respond successfully.</div>",
            unsafe_allow_html=True,
        )
        st.write("")
        if st.button("Retry Agent Connection", use_container_width=True):
            load_agents.clear()
            st.rerun()
        st.caption(f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec")
        return

    agents = [normalize_agent(a) for a in agents_raw]

    kpi1, kpi2, kpi3, kpi4 = st.columns(4, gap="medium")
    with kpi1:
        render_kpi("Total Agents", len(agents))
    with kpi2:
        render_kpi("Online", sum(1 for a in agents if a["status"] == "ONLINE"), variant="online")
    with kpi3:
        render_kpi("Endpoints", sum(1 for a in agents if a["type"] == "ENDPOINT"), variant="endpoint")
    with kpi4:
        render_kpi("Infrastructure", sum(1 for a in agents if a["type"] == "SERVER"), variant="server")

    st.write("")
    with st.container(border=True):
        hdr_col, type_col, status_col, refresh_col = st.columns(
            [3.2, 1.3, 1.3, 0.9], gap="small", vertical_alignment="bottom"
        )
        with hdr_col:
            inv_svg = icon_svg("dashboard", size=16, color="#60A5FA")
            st.markdown(
                f'<div class="agents-subhead">{inv_svg}<span>Agent Inventory</span></div>',
                unsafe_allow_html=True,
            )
        with type_col:
            selected_type = st.selectbox("Type", ["All", "Endpoint", "Server"], index=0)
        with status_col:
            selected_status = st.selectbox("Status", ["All", "ONLINE", "OFFLINE", "NEVER CONNECTED"], index=0)
        with refresh_col:
            if st.button("Refresh", use_container_width=True):
                load_agents.clear()
                st.rerun()

    visible_agents = agents
    if selected_type == "Endpoint":
        visible_agents = [a for a in visible_agents if a["type"] == "ENDPOINT"]
    elif selected_type == "Server":
        visible_agents = [a for a in visible_agents if a["type"] == "SERVER"]
    if selected_status != "All":
        visible_agents = [a for a in visible_agents if a["status"] == selected_status]

    if not visible_agents:
        with st.container(border=True):
            st.info("No monitored agents match the selected filters.")
    else:
        cols_per_row = 3
        for row_start in range(0, len(visible_agents), cols_per_row):
            batch = visible_agents[row_start : row_start + cols_per_row]
            card_columns = st.columns(cols_per_row, gap="medium")
            for idx, agent in enumerate(batch):
                with card_columns[idx]:
                    render_agent_card(agent)

    st.markdown(
        '<div class="agents-note">SOC-SERVER is the Wazuh management infrastructure. '
        "Windows and Ubuntu entries are monitored endpoints.</div>",
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()
   