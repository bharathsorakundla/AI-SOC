import streamlit as st
import time

from config import PAGE_CONFIG, apply_enterprise_theme, ACCENT_BLUE
from auth import login, render_user_profile
from api import SOCAPI


# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(**PAGE_CONFIG)
apply_enterprise_theme()

api = SOCAPI()


# =============================================================================
# HOME PAGE DESIGN
# =============================================================================

st.markdown(
    """
    <style>

    .block-container {
        max-width: 1250px;
        padding-top: 2.5rem;
        padding-bottom: 2rem;
    }

    .home-kicker {
        color: #3b82f6;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.12em;
        margin-bottom: 8px;
    }

    .home-title {
        font-size: 2.1rem;
        font-weight: 750;
        line-height: 1.2;
        margin: 0;
    }

    .home-subtitle {
        color: #94a3b8;
        font-size: 0.9rem;
        margin-top: 8px;
        margin-bottom: 24px;
    }

    .system-ready {
        background: #12244a;
        border: 1px solid #2854a6;
        border-radius: 8px;
        padding: 11px 15px;
        color: #60a5fa;
        font-size: 0.82rem;
        margin-bottom: 30px;
    }

    .section-label {
        color: #64748b;
        font-size: 0.7rem;
        font-weight: 700;
        letter-spacing: 0.12em;
        margin-bottom: 12px;
    }

    .module-card {
        background: #111827;
        border: 1px solid #263244;
        border-radius: 9px;
        padding: 20px;
        height: 165px;
        box-sizing: border-box;
    }

    .module-icon {
        font-size: 1.25rem;
        margin-bottom: 12px;
    }

    .module-title {
        color: #f8fafc;
        font-size: 0.98rem;
        font-weight: 700;
        margin-bottom: 7px;
    }

    .module-description {
        color: #94a3b8;
        font-size: 0.78rem;
        line-height: 1.45;
    }

    div.stButton > button {
        width: 100%;
        height: 38px;
        border-radius: 7px;
        background: #151c29;
        border: 1px solid #334155;
        color: #e2e8f0;
        font-size: 0.78rem;
        font-weight: 600;
    }

    div.stButton > button:hover {
        background: #1d4ed8;
        border-color: #3b82f6;
        color: white;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# =============================================================================
# AUTHENTICATION STATE
# =============================================================================

if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False


# =============================================================================
# LOGIN PAGE
# =============================================================================

if not st.session_state["authenticated"]:

    st.markdown(
        """
        <style>
        [data-testid="stSidebar"] {
            display: none;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    _, login_col, _ = st.columns([1, 2, 1])

    with login_col:

        # ---------------------------------------------------------------------
        # LOGIN BRANDING
        # ---------------------------------------------------------------------

        st.markdown(
            f"""
            <div style="text-align:center; margin-top:40px;">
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


        # ---------------------------------------------------------------------
        # LOGIN FORM
        # ---------------------------------------------------------------------

        with st.form("login_gate"):

            username = st.text_input(
                "Username"
            )

            password = st.text_input(
                "Password",
                type="password",
            )

            submitted = st.form_submit_button(
                "AUTHORIZE ACCESS",
                width="stretch",
            )


            # -----------------------------------------------------------------
            # AUTHENTICATION RESULT
            # -----------------------------------------------------------------

            if submitted:

                if login(username, password):

                    st.success("Authorized")

                    time.sleep(0.5)

                    st.rerun()

                else:

                    st.error("Access Denied")


# =============================================================================
# AUTHENTICATED HOME PAGE
# =============================================================================

else:

    render_user_profile()

    username = st.session_state["username"].upper()


    # -------------------------------------------------------------------------
    # HEADER
    # -------------------------------------------------------------------------

    st.markdown(
        '<div class="home-kicker">'
        'AI-SOC / SECURITY OPERATIONS CENTER'
        '</div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        f"""
        <div class="home-title">
            Mission Briefing:
            <span style="color:{ACCENT_BLUE};">
                Agent {username}
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="home-subtitle">'
        'Enterprise security monitoring, detection and '
        'AI-assisted investigation.'
        '</div>',
        unsafe_allow_html=True,
    )


    # -------------------------------------------------------------------------
    # SYSTEM STATUS
    # -------------------------------------------------------------------------

    st.markdown(
        '<div class="system-ready">'
        '● &nbsp; <b>System Ready</b>'
        '<span style="color:#94a3b8;">'
        '&nbsp; Select a security module to begin investigation.'
        '</span>'
        '</div>',
        unsafe_allow_html=True,
    )


    # -------------------------------------------------------------------------
    # SECURITY OPERATIONS
    # -------------------------------------------------------------------------

    st.markdown(
        '<div class="section-label">'
        'SECURITY OPERATIONS'
        '</div>',
        unsafe_allow_html=True,
    )

    col1, col2, col3 = st.columns(
        3,
        gap="medium",
    )


    # -------------------------------------------------------------------------
    # SECURITY DASHBOARD
    # -------------------------------------------------------------------------

    with col1:

        st.markdown(
            """
            <div class="module-card">
                <div class="module-icon">📊</div>
                <div class="module-title">
                    Security Dashboard
                </div>
                <div class="module-description">
                    View security posture, threat score,
                    alert trends and infrastructure health.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button(
            "Open Dashboard →",
            key="home_dashboard",
            width="stretch",
        ):

            st.switch_page(
                "pages/1_📊_Dashboard.py"
            )


    # -------------------------------------------------------------------------
    # LIVE ALERTS
    # -------------------------------------------------------------------------

    with col2:

        st.markdown(
            """
            <div class="module-card">
                <div class="module-icon">🚨</div>
                <div class="module-title">
                    Live Alerts
                </div>
                <div class="module-description">
                    Investigate active detections,
                    severity levels and endpoint security events.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button(
            "Investigate Alerts →",
            key="home_alerts",
            width="stretch",
        ):

            st.switch_page(
                "pages/2_Live_Alerts.py"
            )


    # -------------------------------------------------------------------------
    # SOC COPILOT
    # -------------------------------------------------------------------------

    with col3:

        st.markdown(
            """
            <div class="module-card">
                <div class="module-icon">🤖</div>
                <div class="module-title">
                    SOC Copilot
                </div>
                <div class="module-description">
                    Use AI-assisted analysis to investigate
                    threats, alerts and incidents.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button(
            "Open SOC Copilot →",
            key="home_copilot",
            width="stretch",
        ):

            st.switch_page(
                "pages/4_🤖_SOC_Copilot.py"
            )