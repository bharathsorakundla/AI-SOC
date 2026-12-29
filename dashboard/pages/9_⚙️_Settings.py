import streamlit as st
from streamlit_autorefresh import st_autorefresh

from config import apply_enterprise_theme
from auth import logout, check_auth, render_user_profile
from api import SOCAPI


# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(
    page_title="AI-SOC | Settings",
    page_icon="⚙️",
    layout="wide",
)

apply_enterprise_theme()

check_auth()

st.session_state["current_page"] = "settings"

render_user_profile()

api = SOCAPI()


# =============================================================================
# COMPACT PAGE STYLE
# =============================================================================

st.markdown(
    """
    <style>

        .block-container {
            padding-top: 0.35rem !important;
            padding-bottom: 0.35rem !important;
            max-width: 1250px !important;
        }

        h1 {
            margin-top: 0 !important;
            margin-bottom: 0.15rem !important;
        }

        h2,
        h3 {
            margin-top: 0.15rem !important;
            margin-bottom: 0.35rem !important;
        }

        div[data-testid="stVerticalBlock"] {
            gap: 0.25rem;
        }

        div[data-testid="stHorizontalBlock"] {
            gap: 0.6rem;
        }

    </style>
    """,
    unsafe_allow_html=True,
)


# =============================================================================
# AUTO REFRESH
# =============================================================================
#
# Default: 5 minutes
#
# 1 minute  = 60,000 ms
# 5 minutes = 300,000 ms
# 10 minutes = 600,000 ms
#

REFRESH_OPTIONS = {
    "1 minute": 60_000,
    "5 minutes": 300_000,
    "10 minutes": 600_000,
}


if "settings_refresh_interval" not in st.session_state:
    st.session_state["settings_refresh_interval"] = 300_000


current_refresh_label = next(
    (
        label
        for label, value in REFRESH_OPTIONS.items()
        if value == st.session_state["settings_refresh_interval"]
    ),
    "5 minutes",
)


# Actual Streamlit auto-refresh
st_autorefresh(
    interval=st.session_state["settings_refresh_interval"],
    key="settings_auto_refresh",
)


# =============================================================================
# STATUS CARD
# =============================================================================

def render_status_card(
    title: str,
    status_value: str,
):
    """
    Compact system status card using native Streamlit components.
    """

    status = str(
        status_value or "offline"
    ).strip().lower()

    healthy_states = {
        "online",
        "connected",
        "ready",
        "healthy",
    }

    if status in healthy_states:
        indicator = "🟢"
    else:
        indicator = "🔴"

    with st.container(border=True):

        st.markdown(
            f"**{title}**"
        )

        st.caption(
            f"{indicator} {status.upper()}"
        )


# =============================================================================
# MAIN
# =============================================================================

def main():

    # =========================================================================
    # HEADER
    # =========================================================================

    st.title("⚙️ AI-SOC Settings")

    st.caption(
        "System status and session management"
    )

    st.divider()


    # =========================================================================
    # GET REAL SYSTEM HEALTH
    # =========================================================================

    health = api.get_health()


    # =========================================================================
    # TOP LAYOUT
    # =========================================================================

    system_col, settings_col = st.columns(
        [2.1, 1],
        gap="large",
    )


    # =========================================================================
    # SYSTEM STATUS
    # =========================================================================

    with system_col:

        st.subheader("🖥️ System Status")

        left, right = st.columns(
            2,
            gap="small",
        )


        # ---------------------------------------------------------------------
        # LEFT
        # ---------------------------------------------------------------------

        with left:

            render_status_card(
                "API Gateway",
                health.get(
                    "status",
                    "offline",
                ),
            )

            render_status_card(
                "Database",
                health.get(
                    "database",
                    "offline",
                ),
            )


        # ---------------------------------------------------------------------
        # RIGHT
        # ---------------------------------------------------------------------

        with right:

            render_status_card(
                "AI Engine",
                health.get(
                    "ollama",
                    "offline",
                ),
            )

            render_status_card(
                "Wazuh SIEM",
                health.get(
                    "wazuh",
                    "offline",
                ),
            )


    # =========================================================================
    # APPLICATION SETTINGS
    # =========================================================================

    with settings_col:

        st.subheader("⚙️ Application")

        selected_refresh = st.selectbox(
            "Auto-refresh",
            options=list(
                REFRESH_OPTIONS.keys()
            ),
            index=list(
                REFRESH_OPTIONS.keys()
            ).index(
                current_refresh_label
            ),
        )

        new_interval = REFRESH_OPTIONS[
            selected_refresh
        ]

        if new_interval != st.session_state[
            "settings_refresh_interval"
        ]:

            st.session_state[
                "settings_refresh_interval"
            ] = new_interval

            st.rerun()

        st.caption(
            f"Current interval: {selected_refresh}"
        )


    # =========================================================================
    # ACCOUNT & SESSION
    # =========================================================================

    st.divider()

    st.subheader("👤 Account & Session")

    username = str(
        st.session_state.get(
            "username",
            "UNKNOWN",
        )
    ).upper()


    with st.container(border=True):

        user_col, role_col, logout_col = st.columns(
            [2.5, 1.5, 1.2],
            vertical_alignment="center",
        )


        # ---------------------------------------------------------------------
        # USER
        # ---------------------------------------------------------------------

        with user_col:

            st.markdown(
                f"**{username}**"
            )

            st.caption(
                "Authenticated user"
            )


        # ---------------------------------------------------------------------
        # ROLE
        # ---------------------------------------------------------------------

        with role_col:

            st.markdown(
                "**Role**"
            )

            st.caption(
                "Admin"
            )


        # ---------------------------------------------------------------------
        # LOGOUT
        # ---------------------------------------------------------------------

        with logout_col:

            if st.button(
                "🔴 Logout",
                width="stretch",
            ):
                logout()


# =============================================================================
# RUN
# =============================================================================

if __name__ == "__main__":
    main()