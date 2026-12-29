import time
import logging
import streamlit as st


# =============================================================================
# ABSOLUTE IMPORTS
# =============================================================================

from config import apply_enterprise_theme
from auth import check_auth, render_user_profile
from api import SOCAPI


# =============================================================================
# LOGGER CONFIGURATION
# =============================================================================

logger = logging.getLogger("SOC-Agents")


# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

PAGE_START = time.perf_counter()

st.set_page_config(
    page_title="AI-SOC | Agents",
    page_icon="🖥️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# =============================================================================
# GLOBAL THEME
# =============================================================================

apply_enterprise_theme()


# =============================================================================
# SECURITY GATEKEEPER
# =============================================================================

check_auth()


# =============================================================================
# PAGE STATE
# =============================================================================

st.session_state["current_page"] = "agents"


# =============================================================================
# SIDEBAR USER PROFILE
# =============================================================================

render_user_profile()


# =============================================================================
# API CLIENT
# =============================================================================

api = SOCAPI()


# =============================================================================
# PAGE-SPECIFIC STYLE
# =============================================================================

st.markdown(
    """
    <style>

    /* ============================================================
       MAIN CONTENT
       ============================================================ */

    .block-container {
        max-width: 1350px !important;
        padding-top: 2.6rem !important;
        padding-bottom: 1.5rem !important;
    }


    /* ============================================================
       HEADINGS
       ============================================================ */

    h1 {
        margin-top: 0 !important;
        margin-bottom: 0.2rem !important;
        line-height: 1.08 !important;
    }

    h2 {
        margin-top: 0.25rem !important;
        margin-bottom: 0.35rem !important;
        line-height: 1.15 !important;
    }

    h3 {
        margin-top: 0.15rem !important;
        margin-bottom: 0.25rem !important;
        line-height: 1.15 !important;
    }


    /* ============================================================
       COLUMNS
       ============================================================ */

    div[data-testid="column"] {
        padding-top: 0 !important;
        padding-bottom: 0 !important;
    }


    /* ============================================================
       DIVIDERS
       ============================================================ */

    hr {
        margin-top: 0.45rem !important;
        margin-bottom: 0.6rem !important;
    }


    /* ============================================================
       PAGE KICKER
       ============================================================ */

    .agents-kicker {
        color: #3b82f6;
        font-size: 0.70rem;
        font-weight: 700;
        letter-spacing: 0.045em;
        line-height: 1.2;
        margin-bottom: 0.35rem;
    }


    /* ============================================================
       PAGE SUBTITLE
       ============================================================ */

    .agents-subtitle {
        color: #94a3b8;
        font-size: 0.80rem;
        line-height: 1.3;
        margin-bottom: 0.55rem;
    }


    /* ============================================================
       AGENT NAME
       ============================================================ */

    .agent-name {
        color: #f8fafc;
        font-size: 0.92rem;
        font-weight: 700;
        line-height: 1.25;
        overflow-wrap: anywhere;
    }


    /* ============================================================
       AGENT ID
       ============================================================ */

    .agent-id {
        color: #94a3b8;
        font-size: 0.68rem;
        line-height: 1.2;
        margin-top: 0.12rem;
    }


    /* ============================================================
       STATUS
       ============================================================ */

    .status-online {
        color: #4ade80;
        font-size: 0.76rem;
        font-weight: 700;
        white-space: nowrap;
        text-align: right;
    }

    .status-offline {
        color: #f87171;
        font-size: 0.76rem;
        font-weight: 700;
        white-space: nowrap;
        text-align: right;
    }

    .status-never {
        color: #fbbf24;
        font-size: 0.76rem;
        font-weight: 700;
        white-space: nowrap;
        text-align: right;
    }


    /* ============================================================
       DETAIL LABEL
       ============================================================ */

    .detail-label {
        color: #64748b;
        font-size: 0.61rem;
        font-weight: 700;
        letter-spacing: 0.045em;
        line-height: 1.2;
        margin-bottom: 0.15rem;
    }


    /* ============================================================
       DETAIL VALUE
       ============================================================ */

    .detail-value {
        color: #f8fafc;
        font-size: 0.75rem;
        font-weight: 600;
        line-height: 1.25;
        overflow-wrap: anywhere;
    }

    .detail-type {
        color: #60a5fa;
    }


    /* ============================================================
       ARCHITECTURE NOTE
       ============================================================ */

    .agents-note {
        color: #94a3b8;
        font-size: 0.73rem;
        line-height: 1.35;
        margin-top: 0.45rem;
    }


    /* ============================================================
       BACKEND ERROR
       ============================================================ */

    .backend-error {
        border: 1px solid #7f1d1d;
        border-radius: 8px;
        padding: 0.8rem 1rem;
        background: rgba(127, 29, 29, 0.12);
        color: #fca5a5;
        font-size: 0.80rem;
        line-height: 1.4;
    }


    /* ============================================================
       BUTTONS
       ============================================================ */

    div.stButton > button {
        min-height: 2.15rem !important;
        height: 2.15rem !important;
        padding-top: 0.2rem !important;
        padding-bottom: 0.2rem !important;
    }


    /* ============================================================
       SELECTBOX
       ============================================================ */

    div[data-baseweb="select"] {
        min-height: 2.2rem !important;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# =============================================================================
# LOAD AGENTS
# =============================================================================

def load_agents():
    """
    Retrieve the real Wazuh agent inventory through FastAPI.

    Returns:
        list -> successful API response
        None -> backend/API failure
    """

    try:

        result = api.get_agents()

        if result is None:
            return []

        return result

    except Exception as e:

        logger.error(
            f"Failed to retrieve Wazuh agent inventory: {e}",
            exc_info=True,
        )

        return None


# =============================================================================
# NORMALIZE AGENT
# =============================================================================

def normalize_agent(agent):
    """
    Normalize real Wazuh agent data for dashboard display.

    Wazuh IDs are preserved exactly.
    """

    name = str(
        agent.get(
            "name",
            "Unknown Agent",
        )
        or "Unknown Agent"
    )

    agent_id = str(
        agent.get(
            "id",
            "N/A",
        )
        or "N/A"
    )

    role = str(
        agent.get(
            "role",
            "",
        )
        or ""
    ).lower()

    os_name = str(
        agent.get(
            "os",
            "Unknown",
        )
        or "Unknown"
    )

    status = str(
        agent.get(
            "status",
            "offline",
        )
        or "offline"
    ).lower()


    # =========================================================================
    # SERVER / INFRASTRUCTURE
    # =========================================================================

    if (
        agent_id == "000"
        or "soc-server" in name.lower()
        or "server" in role
    ):

        agent_type = "SERVER"

        os_name = "Ubuntu Server 24.04 LTS"


    # =========================================================================
    # MONITORED ENDPOINT
    # =========================================================================

    else:

        agent_type = "ENDPOINT"

        if "windows" in name.lower():

            os_name = "Windows 11"

        elif "ubuntu" in name.lower():

            os_name = "Ubuntu 24.04 LTS"


    # =========================================================================
    # CONNECTION STATUS
    # =========================================================================

    if status in {
        "online",
        "active",
        "connected",
    }:

        status_text = "ONLINE"
        status_class = "status-online"
        status_icon = "🟢"


    elif status in {
        "never_connected",
        "never connected",
    }:

        status_text = "NEVER CONNECTED"
        status_class = "status-never"
        status_icon = "🟡"


    else:

        status_text = "OFFLINE"
        status_class = "status-offline"
        status_icon = "🔴"


    return {
        "name": name,
        "id": agent_id,
        "type": agent_type,
        "os": os_name,
        "status": status_text,
        "status_class": status_class,
        "status_icon": status_icon,
    }


# =============================================================================
# KPI CARD
# =============================================================================

def render_kpi(label, value):

    with st.container(border=True):

        st.markdown(
            f"""
            <div class="detail-label">
                {label}
            </div>

            <div style="
                color:#f8fafc;
                font-size:1.55rem;
                font-weight:700;
                line-height:1;
            ">
                {value}
            </div>
            """,
            unsafe_allow_html=True,
        )


# =============================================================================
# AGENT CARD
# =============================================================================

def render_agent_card(agent):

    name = agent["name"]
    agent_id = agent["id"]
    agent_type = agent["type"]
    os_name = agent["os"]
    status = agent["status"]
    status_class = agent["status_class"]
    status_icon = agent["status_icon"]


    with st.container(border=True):

        # =====================================================================
        # AGENT HEADER
        # =====================================================================

        name_col, status_col = st.columns(
            [3.2, 1.0],
            gap="small",
        )


        # ---------------------------------------------------------------------
        # AGENT NAME + ID
        # ---------------------------------------------------------------------

        with name_col:

            st.markdown(
                f"""
                <div class="agent-name">
                    🖥️ {name}
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                f"""
                <div class="agent-id">
                    Agent ID: {agent_id}
                </div>
                """,
                unsafe_allow_html=True,
            )


        # ---------------------------------------------------------------------
        # STATUS
        # ---------------------------------------------------------------------

        with status_col:

            st.markdown(
                f"""
                <div class="{status_class}">
                    {status_icon} {status}
                </div>
                """,
                unsafe_allow_html=True,
            )


        # =====================================================================
        # DIVIDER
        # =====================================================================

        st.divider()


        # =====================================================================
        # AGENT DETAILS
        # =====================================================================

        type_col, os_col = st.columns(
            [1.0, 2.0],
            gap="medium",
        )


        # ---------------------------------------------------------------------
        # TYPE
        # ---------------------------------------------------------------------

        with type_col:

            st.markdown(
                """
                <div class="detail-label">
                    TYPE
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                f"""
                <div class="detail-value detail-type">
                    {agent_type}
                </div>
                """,
                unsafe_allow_html=True,
            )


        # ---------------------------------------------------------------------
        # OPERATING SYSTEM
        # ---------------------------------------------------------------------

        with os_col:

            st.markdown(
                """
                <div class="detail-label">
                    OPERATING SYSTEM
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                f"""
                <div class="detail-value">
                    {os_name}
                </div>
                """,
                unsafe_allow_html=True,
            )


# =============================================================================
# MAIN PAGE
# =============================================================================

def main():

    # =========================================================================
    # 1. PAGE HEADER
    # =========================================================================

    st.markdown(
        """
        <div class="agents-kicker">
            SECURITY MONITORING / ENDPOINT INVENTORY
        </div>
        """,
        unsafe_allow_html=True,
    )


    st.title("🖥️ Monitored Agents")


    st.markdown(
        """
        <div class="agents-subtitle">
            Wazuh agent inventory and connection status
        </div>
        """,
        unsafe_allow_html=True,
    )


    st.divider()


    # =========================================================================
    # 2. LOAD REAL WAZUH DATA
    # =========================================================================

    agents_raw = load_agents()


    # =========================================================================
    # 3. BACKEND FAILURE
    # =========================================================================

    if agents_raw is None:

        st.markdown(
            """
            <div class="backend-error">
                <strong>Unable to retrieve Wazuh agent inventory.</strong><br>
                The FastAPI/Wazuh agent query did not respond successfully.
                This is a backend connectivity issue, not an empty inventory.
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.write("")


        if st.button(
            "🔄 Retry Agent Connection",
            width="stretch",
        ):

            try:
                st.cache_data.clear()
            except Exception:
                pass

            st.rerun()


        st.markdown(
            """
            <div class="agents-note">
                Expected source: Wazuh Manager → agent_control → FastAPI.
            </div>
            """,
            unsafe_allow_html=True,
        )


        st.markdown(
            "<div style='height: 0.8rem;'></div>",
            unsafe_allow_html=True,
        )


        st.caption(
            f"Page render time: "
            f"{time.perf_counter() - PAGE_START:.2f} sec"
        )

        return


    # =========================================================================
    # 4. NORMALIZE AGENTS
    # =========================================================================

    agents = [
        normalize_agent(agent)
        for agent in agents_raw
    ]


    # =========================================================================
    # 5. COUNTS
    # =========================================================================

    total_agents = len(agents)

    online_agents = sum(
        1
        for agent in agents
        if agent["status"] == "ONLINE"
    )

    endpoint_agents = sum(
        1
        for agent in agents
        if agent["type"] == "ENDPOINT"
    )

    infrastructure_agents = sum(
        1
        for agent in agents
        if agent["type"] == "SERVER"
    )


    # =========================================================================
    # 6. AGENT OVERVIEW
    # =========================================================================

    st.subheader("Agent Overview")


    kpi1, kpi2, kpi3, kpi4 = st.columns(
        4,
        gap="small",
    )


    with kpi1:
        render_kpi(
            "TOTAL AGENTS",
            total_agents,
        )


    with kpi2:
        render_kpi(
            "ONLINE",
            online_agents,
        )


    with kpi3:
        render_kpi(
            "ENDPOINTS",
            endpoint_agents,
        )


    with kpi4:
        render_kpi(
            "INFRASTRUCTURE",
            infrastructure_agents,
        )


    # =========================================================================
    # 7. INVENTORY HEADER
    # =========================================================================

    st.write("")


    inventory_col, refresh_col = st.columns(
        [5.0, 1.0],
        vertical_alignment="bottom",
    )


    with inventory_col:

        st.subheader("Agent Inventory")


    with refresh_col:

        if st.button(
            "🔄 Refresh",
            width="stretch",
        ):

            try:
                st.cache_data.clear()
            except Exception:
                pass

            st.rerun()


    # =========================================================================
    # 8. FILTER
    # =========================================================================

    filter_col, spacer_col = st.columns(
        [1.8, 4.2],
        gap="small",
    )


    with filter_col:

        selected_type = st.selectbox(
            "Agent Type",
            [
                "All",
                "Endpoint",
                "Server",
            ],
            index=0,
        )


    # =========================================================================
    # 9. APPLY FILTER
    # =========================================================================

    if selected_type == "Endpoint":

        visible_agents = [
            agent
            for agent in agents
            if agent["type"] == "ENDPOINT"
        ]

    elif selected_type == "Server":

        visible_agents = [
            agent
            for agent in agents
            if agent["type"] == "SERVER"
        ]

    else:

        visible_agents = agents


    # =========================================================================
    # 10. INVENTORY CARDS
    # =========================================================================

    if not visible_agents:

        with st.container(border=True):

            st.info(
                "No monitored agents are currently available."
            )

    else:

        card_columns = st.columns(
            3,
            gap="medium",
        )


        for index, agent in enumerate(visible_agents):

            with card_columns[index % 3]:

                render_agent_card(agent)


    # =========================================================================
    # 11. ARCHITECTURE NOTE
    # =========================================================================

    st.markdown(
        """
        <div class="agents-note">
            SOC-SERVER is the Wazuh management infrastructure.
            Windows and Ubuntu entries are monitored endpoints.
        </div>
        """,
        unsafe_allow_html=True,
    )


# =============================================================================
# APPLICATION ENTRY POINT
# =============================================================================

if __name__ == "__main__":

    main()

    # Extra separation before diagnostic timing
    st.markdown(
        "<div style='height: 0.8rem;'></div>",
        unsafe_allow_html=True,
    )

    st.caption(
        f"Page render time: "
        f"{time.perf_counter() - PAGE_START:.2f} sec"
    )