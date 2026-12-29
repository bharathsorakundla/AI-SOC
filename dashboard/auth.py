import base64
import json
import time

import requests
import streamlit as st
from streamlit_cookies_controller import CookieController

from config import BASE_URL


# =============================================================================
# CONFIGURATION
# =============================================================================

AUTH_COOKIE_NAME = "ai_soc_access_token"

AUTH_TIMEOUT = 5


# =============================================================================
# COOKIE CONTROLLER
# =============================================================================

# IMPORTANT:
# Do NOT use st.cache_resource here.
cookie_controller = CookieController()


# =============================================================================
# SESSION HELPERS
# =============================================================================

def _set_session(token: str, username: str) -> None:
    """
    Store authenticated user information in Streamlit session state.
    """

    st.session_state["token"] = token
    st.session_state["authenticated"] = True
    st.session_state["username"] = username


def _clear_session() -> None:
    """
    Clear authentication information from Streamlit session state.
    """

    st.session_state.pop("token", None)
    st.session_state.pop("username", None)

    st.session_state["authenticated"] = False


# =============================================================================
# COOKIE HELPERS
# =============================================================================

def _save_auth_cookie(token: str, username: str) -> bool:
    """
    Save authentication information in the browser.

    The cookie contains the JWT and username.

    The cookie is intentionally stored as a normal string-compatible
    object so CookieController can reliably return it after a
    browser refresh.
    """

    try:

        cookie_data = {
            "token": token,
            "username": username,
        }

        cookie_controller.set(
            AUTH_COOKIE_NAME,
            cookie_data,
        )

        return True

    except Exception as exc:

        print(
            f"[AUTH] Failed to save authentication cookie: {exc}"
        )

        return False


def _get_auth_cookie():
    """
    Read authentication information from the browser.

    Supports:

        {
            "token": "...",
            "username": "admin"
        }

    and older cookie formats.
    """

    try:

        cookie = cookie_controller.get(
            AUTH_COOKIE_NAME
        )

        if not cookie:
            return None


        # ---------------------------------------------------------------------
        # Current format
        # ---------------------------------------------------------------------

        if isinstance(cookie, dict):

            token = cookie.get("token")

            username = cookie.get(
                "username",
                "admin",
            )

            if token:

                return {
                    "token": str(token),
                    "username": str(username),
                }


            # -----------------------------------------------------------------
            # Compatibility with possible older format
            # -----------------------------------------------------------------

            value = cookie.get("value")

            if isinstance(value, dict):

                token = value.get("token")

                username = value.get(
                    "username",
                    "admin",
                )

                if token:

                    return {
                        "token": str(token),
                        "username": str(username),
                    }


            if isinstance(value, str):

                return {
                    "token": value,
                    "username": "admin",
                }


            return None


        # ---------------------------------------------------------------------
        # Plain string format
        # ---------------------------------------------------------------------

        if isinstance(cookie, str):

            return {
                "token": cookie,
                "username": "admin",
            }


        return None


    except Exception as exc:

        print(
            f"[AUTH] Failed to read authentication cookie: {exc}"
        )

        return None


def _remove_auth_cookie() -> None:
    """
    Remove browser authentication cookie.
    """

    try:

        cookie_controller.remove(
            AUTH_COOKIE_NAME
        )

    except Exception as exc:

        print(
            f"[AUTH] Failed to remove authentication cookie: {exc}"
        )


# =============================================================================
# JWT EXPIRATION CHECK
# =============================================================================

def _jwt_is_expired(token: str) -> bool:
    """
    Check JWT expiration locally.

    This only checks the 'exp' field.

    Signature verification remains the responsibility of FastAPI.
    """

    try:

        parts = token.split(".")

        if len(parts) != 3:
            return True

        payload = parts[1]

        payload += "=" * (
            4 - len(payload) % 4
        )

        decoded = base64.urlsafe_b64decode(
            payload
        )

        data = json.loads(
            decoded.decode("utf-8")
        )

        exp = data.get("exp")

        if exp is None:
            return False

        return time.time() >= float(exp)

    except Exception:

        return True


# =============================================================================
# BACKEND TOKEN VALIDATION
# =============================================================================

def _validate_token(token: str):
    """
    Validate a newly issued JWT against FastAPI.

    Used only during login.

    Normal browser refresh does NOT require this request.
    """

    if not token:
        return None

    try:

        response = requests.get(
            f"{BASE_URL}/auth/me",
            headers={
                "Authorization": f"Bearer {token}"
            },
            timeout=AUTH_TIMEOUT,
        )

        if response.status_code != 200:
            return None

        data = response.json()

        username = data.get("username")

        if not username:
            return None

        return username

    except Exception:

        return None


# =============================================================================
# RESTORE AUTHENTICATION
# =============================================================================

def restore_authentication() -> bool:
    """
    Restore authentication after Streamlit creates a new session.

    Flow:

        Browser Refresh
              ↓
        Streamlit session recreated
              ↓
        Read browser cookie
              ↓
        Extract JWT
              ↓
        Check local JWT expiration
              ↓
        Restore session_state
              ↓
        User remains logged in
    """

    # -------------------------------------------------------------------------
    # 1. Existing Streamlit session
    # -------------------------------------------------------------------------

    if st.session_state.get(
        "authenticated",
        False,
    ):

        token = st.session_state.get(
            "token"
        )

        if token and not _jwt_is_expired(token):
            return True

        _clear_session()


    # -------------------------------------------------------------------------
    # 2. Read browser cookie
    # -------------------------------------------------------------------------

    auth_data = _get_auth_cookie()

    if not auth_data:
        return False


    token = auth_data.get(
        "token"
    )

    username = auth_data.get(
        "username",
        "admin",
    )


    # -------------------------------------------------------------------------
    # 3. Validate token presence
    # -------------------------------------------------------------------------

    if not token:
        return False


    # -------------------------------------------------------------------------
    # 4. Check JWT expiration locally
    # -------------------------------------------------------------------------

    if _jwt_is_expired(token):

        _remove_auth_cookie()

        _clear_session()

        return False


    # -------------------------------------------------------------------------
    # 5. Restore Streamlit session
    # -------------------------------------------------------------------------

    _set_session(
        token=token,
        username=username,
    )

    print(
        f"[AUTH] Session restored for user: {username}"
    )

    return True


# =============================================================================
# LOGIN
# =============================================================================

def login(
    username: str,
    password: str,
) -> bool:
    """
    Authenticate user against FastAPI.

    Successful login:

        FastAPI
          ↓
        JWT
          ↓
        Streamlit session
          ↓
        Browser cookie
    """

    username = str(
        username or ""
    ).strip()

    password = str(
        password or ""
    )


    if not username or not password:
        return False


    try:

        # ---------------------------------------------------------------------
        # Authenticate with FastAPI
        # ---------------------------------------------------------------------

        response = requests.post(
            f"{BASE_URL}/auth/login",
            data={
                "username": username,
                "password": password,
            },
            timeout=AUTH_TIMEOUT,
        )


        if response.status_code != 200:
            return False


        data = response.json()

        token = data.get(
            "access_token"
        )


        if not token:
            return False


        # ---------------------------------------------------------------------
        # Verify newly issued token
        # ---------------------------------------------------------------------

        verified_username = _validate_token(
            token
        )


        if not verified_username:
            return False


        # ---------------------------------------------------------------------
        # Store Streamlit session
        # ---------------------------------------------------------------------

        _set_session(
            token=token,
            username=verified_username,
        )


        # ---------------------------------------------------------------------
        # Store browser cookie
        # ---------------------------------------------------------------------

        cookie_saved = _save_auth_cookie(
            token=token,
            username=verified_username,
        )


        if not cookie_saved:

            print(
                "[AUTH] WARNING: Login successful but browser cookie "
                "could not be saved."
            )


        # ---------------------------------------------------------------------
        # Give browser component time to process cookie
        # ---------------------------------------------------------------------

        time.sleep(0.5)


        return True


    except requests.RequestException as exc:

        st.error(
            "Authentication Service Offline"
        )

        st.caption(
            str(exc)
        )

        return False


    except Exception as exc:

        st.error(
            "Authentication failed"
        )

        st.caption(
            str(exc)
        )

        return False


# =============================================================================
# LOGOUT
# =============================================================================

def logout() -> None:
    """
    Completely terminate the current session.
    """

    # -------------------------------------------------------------------------
    # Remove browser cookie
    # -------------------------------------------------------------------------

    _remove_auth_cookie()

    time.sleep(0.2)


    # -------------------------------------------------------------------------
    # Clear Streamlit authentication
    # -------------------------------------------------------------------------

    _clear_session()


    # -------------------------------------------------------------------------
    # Clear application state
    # -------------------------------------------------------------------------

    keys_to_clear = [
        "current_page",
        "refresh_interval",
        "selected_incident",
        "selected_alert",
        "copilot_response",
        "selected_report_data",
    ]


    for key in keys_to_clear:

        st.session_state.pop(
            key,
            None,
        )


    # -------------------------------------------------------------------------
    # Return to login portal
    # -------------------------------------------------------------------------

    st.switch_page(
        "Home.py"
    )


# =============================================================================
# ROUTE PROTECTION
# =============================================================================

def check_auth() -> None:
    """
    Protect application pages.

    Browser refresh is handled using the browser authentication cookie.
    """

    if restore_authentication():
        return


    # -------------------------------------------------------------------------
    # Authentication failed
    # -------------------------------------------------------------------------

    st.markdown(
        """
        <style>

        [data-testid="stSidebar"] {
            display: none;
        }

        .block-container {
            padding-top: 4rem !important;
        }

        </style>
        """,
        unsafe_allow_html=True,
    )


    st.warning(
        "🔒 Restricted Access"
    )


    if st.button(
        "Return to Login Portal",
        key="return_login_button",
    ):

        st.switch_page(
            "Home.py"
        )


    st.stop()


# =============================================================================
# SIDEBAR USER PROFILE
# =============================================================================

def render_user_profile() -> None:
    """
    Display authenticated user information in sidebar.
    """

    if not st.session_state.get(
        "authenticated",
        False,
    ):
        return


    username = str(
        st.session_state.get(
            "username",
            "ANALYST",
        )
    ).upper()


    st.sidebar.markdown(
        "### 👤 Current User"
    )


    st.sidebar.markdown(
        f"**{username}**"
    )


    st.sidebar.caption(
        "🟢 Session Active"
    )


    st.sidebar.markdown(
        "---"
    )


    page_name = st.session_state.get(
        "current_page",
        "dashboard",
    )


    logout_clicked = st.sidebar.button(
        "🚪 Logout",
        key=f"logout_button_{page_name}",
    )


    if logout_clicked:

        logout()