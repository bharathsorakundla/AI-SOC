import base64
import json
import time

import requests
import streamlit as st
from streamlit_cookies_controller import CookieController

from config import BASE_URL
from icons import icon_svg

# =============================================================================
# CONFIGURATION
# =============================================================================

AUTH_COOKIE_NAME = "ai_soc_access_token"
AUTH_TIMEOUT = 15

# =============================================================================
# COOKIE CONTROLLER
# =============================================================================

# IMPORTANT: Do NOT use st.cache_resource here.
cookie_controller = CookieController()

# =============================================================================
# SESSION HELPERS
# =============================================================================

def _set_session(token: str, username: str) -> None:
    st.session_state["token"] = token
    st.session_state["authenticated"] = True
    st.session_state["username"] = username


def _clear_session() -> None:
    st.session_state.pop("token", None)
    st.session_state.pop("username", None)
    st.session_state["authenticated"] = False

# =============================================================================
# COOKIE HELPERS
# =============================================================================

def _save_auth_cookie(token: str, username: str) -> bool:
    try:
        cookie_controller.set(
            AUTH_COOKIE_NAME,
            {"token": token, "username": username},
        )
        return True
    except Exception as exc:
        print(f"[AUTH] Failed to save authentication cookie: {exc}")
        return False


def _get_auth_cookie():
    try:
        cookie = cookie_controller.get(AUTH_COOKIE_NAME)
        if not cookie:
            return None

        if isinstance(cookie, dict):
            token = cookie.get("token")
            username = cookie.get("username", "admin")
            if token:
                return {"token": str(token), "username": str(username)}

            value = cookie.get("value")
            if isinstance(value, dict):
                token = value.get("token")
                username = value.get("username", "admin")
                if token:
                    return {"token": str(token), "username": str(username)}
            if isinstance(value, str):
                return {"token": value, "username": "admin"}
            return None

        if isinstance(cookie, str):
            return {"token": cookie, "username": "admin"}

        return None
    except Exception as exc:
        print(f"[AUTH] Failed to read authentication cookie: {exc}")
        return None


def _remove_auth_cookie() -> None:
    try:
        cookie_controller.remove(AUTH_COOKIE_NAME)
    except Exception as exc:
        print(f"[AUTH] Failed to remove authentication cookie: {exc}")

# =============================================================================
# JWT EXPIRATION CHECK
# =============================================================================

def _jwt_is_expired(token: str) -> bool:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return True

        payload = parts[1]
        payload += "=" * (4 - len(payload) % 4)
        decoded = base64.urlsafe_b64decode(payload)
        data = json.loads(decoded.decode("utf-8"))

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
    if not token:
        return None

    try:
        response = requests.get(
            f"{BASE_URL}/auth/me",
            headers={"Authorization": f"Bearer {token}"},
            timeout=AUTH_TIMEOUT,
        )
        if response.status_code != 200:
            return None

        data = response.json()
        return data.get("username") or None
    except Exception:
        return None

# =============================================================================
# RESTORE AUTHENTICATION
# =============================================================================

def restore_authentication() -> bool:
    if st.session_state.get("authenticated", False):
        token = st.session_state.get("token")
        if token and not _jwt_is_expired(token):
            return True
        _clear_session()

    auth_data = _get_auth_cookie()
    if not auth_data:
        return False

    token = auth_data.get("token")
    username = auth_data.get("username", "admin")
    if not token:
        return False

    if _jwt_is_expired(token):
        _remove_auth_cookie()
        _clear_session()
        return False

    _set_session(token=token, username=username)
    return True

# =============================================================================
# LOGIN
# =============================================================================

def login(username: str, password: str) -> bool:
    username = str(username or "").strip()
    password = str(password or "")
    if not username or not password:
        return False

    try:
        response = requests.post(
            f"{BASE_URL}/auth/login",
            data={"username": username, "password": password},
            timeout=AUTH_TIMEOUT,
        )
        if response.status_code != 200:
            return False

        data = response.json()
        token = data.get("access_token")
        if not token:
            return False

        verified_username = _validate_token(token)
        if not verified_username:
            return False

        _set_session(token=token, username=verified_username)
        cookie_saved = _save_auth_cookie(token=token, username=verified_username)
        if not cookie_saved:
            print("[AUTH] WARNING: Login successful but browser cookie could not be saved.")

        return True
    except requests.RequestException as exc:
        st.error("Authentication Service Offline")
        st.caption(str(exc))
        return False
    except Exception as exc:
        st.error("Authentication failed")
        st.caption(str(exc))
        return False

# =============================================================================
# LOGOUT
# =============================================================================

def logout() -> None:
    _remove_auth_cookie()
    _clear_session()

    keys_to_clear = [
        "current_page",
        "refresh_interval",
        "selected_incident",
        "selected_alert",
        "copilot_response",
        "selected_report_data",
    ]
    for key in keys_to_clear:
        st.session_state.pop(key, None)

    st.switch_page("Home.py")

# =============================================================================
# ROUTE PROTECTION
# =============================================================================

def check_auth() -> None:
    if restore_authentication():
        return

    st.markdown(
        """
        <style>
        [data-testid="stSidebar"] { display: none; }
        .block-container { padding-top: 4rem !important; }
        </style>
        """,
        unsafe_allow_html=True,
    )

    lock_svg = icon_svg("lock", size=16, color="#FBBF24")
    st.markdown(
        f'<div style="display:flex;align-items:center;gap:0.5rem;padding:0.85rem 1.05rem;'
        f'border-radius:10px;background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.35);'
        f'color:#FDE68A;font-weight:600;margin-bottom:0.85rem;">'
        f'{lock_svg}<span>Restricted Access — Operator authentication required.</span></div>',
        unsafe_allow_html=True,
    )

    if st.button("Return to Login Portal", key="return_login_button"):
        st.switch_page("Home.py")
    st.stop()

# =============================================================================
# SIDEBAR USER PROFILE
# =============================================================================

def render_user_profile() -> None:
    if not st.session_state.get("authenticated", False):
        return

    username = str(st.session_state.get("username", "ANALYST")).upper()
    page_name = st.session_state.get("current_page", "dashboard")

    user_svg = icon_svg("user", size=14, color="#94A3B8")

    st.sidebar.markdown(
        f"""
        <div style="margin-top:0.5rem;margin-bottom:0.4rem;padding:0.65rem 0.8rem;border-radius:10px;
                    background:rgba(15,23,42,0.78);border:1px solid #1e293b;">
            <div style="display:flex;align-items:center;gap:0.4rem;font-size:0.72rem;
                        color:#94a3b8;font-weight:700;letter-spacing:0.06em;">
                {user_svg}<span>CURRENT USER</span>
            </div>
            <div style="font-size:0.95rem;color:#f8fafc;font-weight:700;margin-top:0.22rem;">
                {username}
            </div>
            <div style="display:flex;align-items:center;gap:0.38rem;font-size:0.78rem;
                        color:#34d399;margin-top:0.18rem;">
                <span style="width:7px;height:7px;border-radius:50%;background:#22c55e;display:inline-block;"></span>
                <span>Session Active</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.sidebar.button(
        "Sign Out",
        icon=":material/logout:",
        key=f"logout_button_{page_name}",
        use_container_width=True,
    ):
        logout()