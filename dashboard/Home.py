import time
import streamlit as st

from config import (
    PAGE_CONFIG,
    apply_enterprise_theme,
)

from auth import (
    login,
    render_user_profile,
    restore_authentication,
)

from api import SOCAPI


# =============================================================================
# PAGE CONFIGURATION
# =============================================================================

st.set_page_config(
    **PAGE_CONFIG
)

apply_enterprise_theme()


# =============================================================================
# API
# =============================================================================

api = SOCAPI()


# =============================================================================
# ENTERPRISE SOC THEME
# =============================================================================

st.markdown(
    """
    <style>

    /* ===================================================================== */
    /* GLOBAL PAGE                                                           */
    /* ===================================================================== */

    .block-container {
        max-width: 1250px;

        /* More breathing room at the top so the header is never cut */
        padding-top: 2.05rem;
        padding-bottom: 1.15rem;
    }


    /* ===================================================================== */
    /* MAIN PAGE TITLE                                                       */
    /* ===================================================================== */

    h1 {
        margin-top: 0;
        margin-bottom: 0.35rem;

        font-size: 2.55rem;
        line-height: 1.12;
        font-weight: 750;
        letter-spacing: -0.025em;
    }

    h3 {
        margin-top: 0;
        margin-bottom: 0.25rem;
    }


    /* ===================================================================== */
    /* HOME PAGE KICKER                                                      */
    /* ===================================================================== */

    .home-kicker {
        color: #3B82F6;

        font-size: 0.76rem;
        font-weight: 750;

        letter-spacing: 0.12em;

        margin-top: 0;
        margin-bottom: 0.45rem;
    }


    /* ===================================================================== */
    /* SUBTITLE                                                              */
    /* ===================================================================== */

    .home-subtitle {
        color: #94A3B8;

        font-size: 0.84rem;
        line-height: 1.5;

        margin-top: 0;
        margin-bottom: 0.85rem;
    }


    /* ===================================================================== */
    /* SECTION LABELS                                                        */
    /* ===================================================================== */

    .section-label {
        color: #60A5FA;

        /* Increased from 0.68rem */
        font-size: 0.78rem;

        font-weight: 750;

        letter-spacing: 0.12em;

        margin-top: 0.95rem;
        margin-bottom: 0.48rem;
    }


    /* ===================================================================== */
    /* METRIC CARDS                                                          */
    /* ===================================================================== */

    div[data-testid="stMetric"] {
        background: #111827;

        border: 1px solid #263244;
        border-radius: 8px;

        padding: 10px 14px;
    }


    div[data-testid="stMetricLabel"] {
        font-size: 0.70rem;
        font-weight: 650;
    }


    div[data-testid="stMetricValue"] {
        font-size: 2.05rem;
        line-height: 1.1;
    }


    /* ===================================================================== */
    /* OPERATION CARDS                                                       */
    /* ===================================================================== */

    div[data-testid="stVerticalBlockBorderWrapper"] {
        border-color: #263244;
        border-radius: 8px;
    }


    /* ===================================================================== */
    /* OPERATION CARD TITLES                                                 */
    /* ===================================================================== */

    .operation-title {
        color: #F8FAFC;

        font-size: 1.10rem;
        font-weight: 700;

        line-height: 1.3;

        margin-bottom: 0.28rem;
    }


    .operation-description {
        color: #94A3B8;

        font-size: 0.78rem;
        line-height: 1.5;

        min-height: 42px;

        margin-bottom: 0.4rem;
    }


    /* ===================================================================== */
    /* BUTTONS                                                               */
    /* ===================================================================== */

    div.stButton > button {
        width: 100%;

        min-height: 34px;
        height: 34px;

        border-radius: 6px;

        border: 1px solid #334155;

        background: #151C29;
        color: #E2E8F0;

        font-size: 0.75rem;
        font-weight: 600;
    }


    div.stButton > button:hover {
        border-color: #3B82F6;

        color: #FFFFFF;

        background: #172033;
    }


    /* ===================================================================== */
    /* LOGIN PAGE                                                            */
    /* ===================================================================== */

    .login-box {
        max-width: 575px;

        margin: 55px auto 0 auto;
    }


    /* ===================================================================== */
    /* LOGIN SIDEBAR                                                         */
    /* ===================================================================== */

    [data-testid="stSidebar"] {
        transition: none !important;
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
# RESTORE AUTHENTICATION
# =============================================================================
#
# Restore the browser session before showing the login page.
# This allows normal browser refresh without unnecessarily requiring
# the user to log in again.
#

if not st.session_state["authenticated"]:
    restore_authentication()


# =============================================================================
# LOGIN PAGE
# =============================================================================

if not st.session_state["authenticated"]:

    # -------------------------------------------------------------------------
    # Hide sidebar while logged out
    # -------------------------------------------------------------------------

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


    # -------------------------------------------------------------------------
    # Login container
    # -------------------------------------------------------------------------

    st.markdown(
        '<div class="login-box">',
        unsafe_allow_html=True,
    )


    # -------------------------------------------------------------------------
    # Branding
    # -------------------------------------------------------------------------

    st.markdown(
        """
        <div style="text-align:center;">
            <h1>
                AI-SOC
                <span style="color:#3B82F6;">
                    ENTERPRISE
                </span>
            </h1>
        </div>
        """,
        unsafe_allow_html=True,
    )


    st.subheader("Cyber Defense Login")


    # -------------------------------------------------------------------------
    # Login form
    # -------------------------------------------------------------------------

    with st.form("login_gate"):

        username = st.text_input(
            "Username",
            placeholder="Enter username",
        )

        password = st.text_input(
            "Password",
            type="password",
            placeholder="Enter password",
        )

        submitted = st.form_submit_button(
            "AUTHORIZE ACCESS",
            width="stretch",
        )


        if submitted:

            if not username or not password:

                st.warning(
                    "Enter username and password."
                )

            elif login(
                username,
                password,
            ):

                st.success(
                    "Authorized"
                )

                time.sleep(0.4)

                st.rerun()

            else:

                st.error(
                    "Access Denied"
                )


    st.markdown(
        "</div>",
        unsafe_allow_html=True,
    )


# =============================================================================
# AUTHENTICATED HOME PAGE
# =============================================================================

else:

    # =========================================================================
    # SIDEBAR
    # =========================================================================

    render_user_profile()


    username = str(
        st.session_state.get(
            "username",
            "ADMIN",
        )
    ).upper()


    # =========================================================================
    # PAGE HEADER
    # =========================================================================

    st.markdown(
        """
        <div class="home-kicker">
            AI-SOC / SECURITY OPERATIONS CENTER
        </div>
        """,
        unsafe_allow_html=True,
    )


    st.title(
        f"Mission Briefing: Agent {username}"
    )


    st.markdown(
        """
        <div class="home-subtitle">
            Enterprise security monitoring, detection and AI-assisted investigation.
        </div>
        """,
        unsafe_allow_html=True,
    )


    # =========================================================================
    # SOC OPERATIONS SNAPSHOT
    # =========================================================================

    st.markdown(
        """
        <div class="section-label">
            SOC OPERATIONS SNAPSHOT
        </div>
        """,
        unsafe_allow_html=True,
    )


    # =========================================================================
    # REAL BACKEND METRICS
    # =========================================================================

    metrics = api.get_metrics()

    if not isinstance(
        metrics,
        dict,
    ):
        metrics = {}


    alerts_count = metrics.get(
        "alerts",
        0,
    )

    incidents_count = metrics.get(
        "incidents",
        0,
    )

    analyses_count = metrics.get(
        "analyses",
        0,
    )

    reports_count = metrics.get(
        "reports",
        0,
    )


    # =========================================================================
    # METRIC ROW
    # =========================================================================

    metric_col1, metric_col2, metric_col3, metric_col4 = st.columns(
        4,
        gap="medium",
    )


    with metric_col1:

        st.metric(
            "SECURITY ALERTS",
            alerts_count,
        )


    with metric_col2:

        st.metric(
            "INCIDENTS",
            incidents_count,
        )


    with metric_col3:

        st.metric(
            "AI ANALYSES",
            analyses_count,
        )


    with metric_col4:

        st.metric(
            "REPORTS",
            reports_count,
        )


    # =========================================================================
    # SECURITY OPERATIONS
    # =========================================================================

    st.markdown(
        """
        <div class="section-label">
            SECURITY OPERATIONS
        </div>
        """,
        unsafe_allow_html=True,
    )


    # =========================================================================
    # OPERATION CARDS
    # =========================================================================

    col1, col2, col3 = st.columns(
        3,
        gap="medium",
    )


    # =========================================================================
    # SECURITY DASHBOARD
    # =========================================================================

    with col1:

        with st.container(
            border=True,
        ):

            st.markdown(
                """
                <div class="operation-title">
                    📊 Security Dashboard
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                """
                <div class="operation-description">
                    Security posture, alert trends and infrastructure health.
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


    # =========================================================================
    # LIVE ALERTS
    # =========================================================================

    with col2:

        with st.container(
            border=True,
        ):

            st.markdown(
                """
                <div class="operation-title">
                    🚨 Live Alerts
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                """
                <div class="operation-description">
                    Active detections, severity levels and endpoint events.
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


    # =========================================================================
    # SOC COPILOT
    # =========================================================================

    with col3:

        with st.container(
            border=True,
        ):

            st.markdown(
                """
                <div class="operation-title">
                    🤖 SOC Copilot
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                """
                <div class="operation-description">
                    AI-assisted investigation of threats, alerts and incidents.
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