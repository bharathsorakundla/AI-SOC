from datetime import datetime, timezone
from typing import List

import streamlit as st

from dashboard.config import BORDER_COLOR, THEME_ACCENT
from icons import SVG_ICONS, icon_svg

# =============================================================================
# GLOBAL NAVIGATION & HEADER COMPONENTS
# =============================================================================


def _resolve_icon(icon: str, size: int = 16, color: str = "#60a5fa") -> str:
    if isinstance(icon, str) and icon in SVG_ICONS:
        return icon_svg(icon, size=size, color=color)
    return f'<span style="font-size:{size}px;color:{color};line-height:1;">{icon}</span>'


def render_page_header(title: str, breadcrumbs: List[str]):
    """Render an enterprise header with breadcrumbs and live UTC clock."""
    breadcrumb_html = " / ".join(
        [
            f'<span style="color:#64748b;font-size:0.75rem;font-weight:500;">{item.upper()}</span>'
            for item in breadcrumbs
        ]
    )
    st.markdown(
        f'<div style="margin-bottom:-10px;">{breadcrumb_html}</div>',
        unsafe_allow_html=True,
    )

    col_title, col_status = st.columns([3, 1])

    with col_title:
        st.title(title)

    with col_status:
        utc_now = datetime.now(timezone.utc).strftime("%H:%M:%S")
        dot_html = (
            '<span style="width:7px;height:7px;border-radius:50%;'
            'background:#22c55e;display:inline-block;"></span>'
        )
        st.markdown(
            f'<div style="text-align:right;margin-top:10px;">'
            f'<p style="color:#94a3b8;font-size:0.75rem;margin:0;'
            f'font-family:JetBrains Mono,Consolas,monospace;">'
            f'SYSTEM TIME: {utc_now} UTC</p>'
            f'<p style="color:#22c55e;font-size:0.65rem;font-weight:700;margin:2px 0 0 0;'
            f'letter-spacing:0.05em;display:inline-flex;align-items:center;gap:5px;">'
            f'{dot_html}<span>LIVE TELEMETRY SYNCED</span></p>'
            f'</div>',
            unsafe_allow_html=True,
        )

    st.markdown(
        f'<hr style="margin:0.5rem 0 1.5rem 0;border-color:{BORDER_COLOR};">',
        unsafe_allow_html=True,
    )


def render_sidebar_info():
    """Render infrastructure health summary for the sidebar."""
    shield_svg = icon_svg("shield", size=13, color="#64748b")
    st.sidebar.divider()
    st.sidebar.markdown(
        f'<div style="display:flex;align-items:center;gap:6px;font-size:0.7rem;'
        f'color:#64748b;font-weight:700;letter-spacing:0.1em;margin-bottom:10px;">'
        f'{shield_svg}<span>INFRASTRUCTURE PULSE</span></div>',
        unsafe_allow_html=True,
    )

    def health_pill(label: str, active: bool):
        color = "#22c55e" if active else "#ef4444"
        st.sidebar.markdown(
            f'<div style="display:flex;justify-content:space-between;'
            f'align-items:center;margin-bottom:8px;">'
            f'<span style="font-size:0.75rem;color:#94a3b8;">{label}</span>'
            f'<span style="height:8px;width:8px;background-color:{color};'
            f'border-radius:50%;box-shadow:0 0 8px {color};display:inline-block;"></span>'
            f'</div>',
            unsafe_allow_html=True,
        )

    health_pill("SIEM Core (Wazuh)", True)
    health_pill("AI Engine (Ollama)", True)
    health_pill("Database (SQLite)", True)
    health_pill("API Gateway", True)


def render_section_header(title: str, icon: str = "shield"):
    """Render a sub-section header with a consistent cyber-accent."""
    icon_html = _resolve_icon(icon, size=18, color=THEME_ACCENT)
    st.markdown(
        f'<div style="display:flex;align-items:center;gap:10px;margin:1.5rem 0 1rem 0;">'
        f'{icon_html}'
        f'<h3 style="margin:0;color:#f8fafc;font-size:1.25rem;">{title}</h3>'
        f'<div style="flex-grow:1;height:1px;background:{BORDER_COLOR};margin-left:10px;"></div>'
        f'</div>',
        unsafe_allow_html=True,
    )


# =============================================================================
# MODAL & OVERLAY HELPERS
# =============================================================================


def render_forensic_focus_banner(incident_id: str):
    """Display a persistent banner when an incident is active in session context."""
    lock_svg = icon_svg("lock", size=18, color=THEME_ACCENT)
    st.markdown(
        f'<div style="background:rgba(59,130,246,0.1);border:1px solid {THEME_ACCENT};'
        f'padding:10px 20px;border-radius:8px;margin-bottom:20px;'
        f'display:flex;align-items:center;gap:15px;">'
        f'{lock_svg}'
        f'<div>'
        f'<p style="margin:0;font-size:0.7rem;color:#3b82f6;font-weight:700;">FORENSIC LOCK ACTIVE</p>'
        f'<p style="margin:0;font-size:0.85rem;color:#f8fafc;">'
        f'Grounding analysis on Case: <b>{incident_id}</b></p>'
        f'</div></div>',
        unsafe_allow_html=True,
    )


def render_footer():
    """Render the footer with versioning and active node ID."""
    node_id = str(st.session_state.get("username", "LOCAL-NODE")).upper()
    st.write("##")
    st.markdown("---")
    f_col1, f_col2 = st.columns(2)
    with f_col1:
        st.markdown(
            '<p style="font-size:0.75rem;color:#64748b;">'
            'AI-SOC Enterprise Platform v2.0.0 Stable<br>'
            '&copy; 2026 Cyber Defense Intelligence. Internal Use Only.'
            '</p>',
            unsafe_allow_html=True,
        )
    with f_col2:
        st.markdown(
            f'<div style="text-align:right;font-size:0.75rem;color:#64748b;">'
            f'BUILD: 2.0.0-PROD-X86<br>'
            f'NODE ID: {node_id}'
            f'</div>',
            unsafe_allow_html=True,
        )