import streamlit as st
import requests
from config import BASE_URL, BORDER_COLOR


# ==========================================================
# Authentication
# ==========================================================

def login(username: str, password: str) -> bool:
    """
    Authenticate against FastAPI backend.
    """

    try:
        payload = {
            "username": username,
            "password": password
        }

        response = requests.post(
            f"{BASE_URL}/auth/login",
            data=payload,
            timeout=10
        )

        if response.status_code == 200:
            token = response.json()["access_token"]

            st.session_state["token"] = token
            st.session_state["authenticated"] = True
            st.session_state["username"] = username

            return True

        return False

    except Exception as e:
        st.error(f"Authentication Service Offline\n\n{e}")
        return False


# ==========================================================
# Logout
# ==========================================================

def logout():
    """
    Clear all session variables.
    """

    keys = list(st.session_state.keys())

    for key in keys:
        del st.session_state[key]

    st.session_state["authenticated"] = False
    st.rerun()


# ==========================================================
# Route Protection
# ==========================================================

def check_auth():
    """
    Prevent unauthorized access to dashboard pages.
    """

    if not st.session_state.get("authenticated", False):

        st.markdown(
            """
            <style>
            [data-testid="stSidebar"]{
                display:none;
            }
            </style>
            """,
            unsafe_allow_html=True,
        )

        st.warning("🔒 Restricted Access")

        if st.button(
            "Return to Login Portal",
            key="return_login_button"
        ):
            st.switch_page("Home.py")

        st.stop()


# ==========================================================
# Sidebar User Profile
# ==========================================================

def render_user_profile():

    if not st.session_state.get("authenticated"):
        return

    username = st.session_state.get("username", "ANALYST").upper()

    st.sidebar.markdown("### 👤 Current User")
    st.sidebar.markdown(f"**{username}**")
    st.sidebar.caption("🟢 Session Active")

    page_name = st.session_state.get("current_page", "dashboard")

    if st.sidebar.button(
        "🚪Logout",
        key=f"logout_button_{page_name}",
    ):
        logout()