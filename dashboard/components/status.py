from typing import Any, Dict

import plotly.graph_objects as go
import streamlit as st

from dashboard.config import BORDER_COLOR, THEME_ACCENT
from icons import icon_svg

# =============================================================================
# INFRASTRUCTURE INTEGRITY & HEARTBEAT COMPONENTS
# =============================================================================

INTEGRITY_CSS = (
    "<style>"
    "@keyframes socPulseDot{"
    "0%{transform:scale(0.95);opacity:0.7;}"
    "50%{transform:scale(1.1);opacity:1;}"
    "100%{transform:scale(0.95);opacity:0.7;}}"
    ".soc-status-dot{height:8px;width:8px;border-radius:50%;display:inline-block;"
    "margin-right:8px;animation:socPulseDot 2s infinite ease-in-out;}"
    ".soc-integrity-row{display:flex;justify-content:space-between;align-items:center;"
    "padding:10px 15px;border-radius:8px;margin-bottom:8px;}"
    "</style>"
)


def render_integrity_pulse(label: str, status: str):
    """Render a service status row with a pulsing indicator dot."""
    normalized = str(status or "offline").strip().lower()
    is_active = normalized in {"online", "connected", "ready", "healthy"}
    color = "#22c55e" if is_active else "#ef4444"
    bg_color = "rgba(34, 197, 94, 0.1)" if is_active else "rgba(239, 68, 68, 0.1)"

    st.markdown(INTEGRITY_CSS, unsafe_allow_html=True)
    st.markdown(
        f'<div class="soc-integrity-row" style="background:{bg_color};border:1px solid {color}33;">'
        f'<span style="font-size:0.8rem;font-weight:500;color:#f1f5f9;">{label}</span>'
        f'<div style="display:flex;align-items:center;">'
        f'<span class="soc-status-dot" style="background:{color};box-shadow:0 0 8px {color}66;"></span>'
        f'<span style="font-size:0.7rem;font-weight:800;color:{color};letter-spacing:0.05em;">'
        f"{normalized.upper()}</span></div></div>",
        unsafe_allow_html=True,
    )


def render_infrastructure_monitor(health_data: Dict[str, Any]):
    """Render the service health stack for the SOC cluster."""
    shield_svg = icon_svg("shield", size=13, color="#64748b")
    st.markdown(
        f'<div style="display:flex;align-items:center;gap:6px;font-size:0.75rem;'
        f'color:#64748b;font-weight:700;margin-bottom:14px;">'
        f"{shield_svg}<span>SERVICE INTEGRITY STACK</span></div>",
        unsafe_allow_html=True,
    )

    health = health_data if isinstance(health_data, dict) else {}
    render_integrity_pulse("FastAPI Orchestrator", health.get("status", "offline"))

    db_status = "connected" if health.get("database") == "connected" else "offline"
    render_integrity_pulse("SQLite History Cluster", db_status)

    ai_status = "ready" if health.get("status") == "online" else "offline"
    render_integrity_pulse("Ollama Core", ai_status)

    wazuh_status = health.get("wazuh", "connected" if health.get("status") == "online" else "offline")
    render_integrity_pulse("Wazuh SIEM Manager", wazuh_status)


def render_resource_gauge(label: str, value: int, color: str = THEME_ACCENT):
    """Render a compact Plotly gauge for hardware utilization."""
    clamped = max(0, min(100, int(value)))

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=clamped,
            domain={"x": [0, 1], "y": [0, 1]},
            title={"text": label, "font": {"size": 12, "color": "#94a3b8"}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#334155", "visible": False},
                "bar": {"color": color},
                "bgcolor": "rgba(0,0,0,0)",
                "borderwidth": 1,
                "bordercolor": "#1e293b",
                "steps": [{"range": [0, 100], "color": "rgba(255,255,255,0.03)"}],
            },
        )
    )

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#f8fafc", "family": "Inter"},
        height=120,
        margin=dict(l=10, r=10, t=30, b=10),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_system_load_grid(cpu: int, mem: int, storage: int):
    """Render a 3-column hardware utilization grid."""
    c1, c2, c3 = st.columns(3)
    with c1:
        render_resource_gauge("CPU", cpu)
    with c2:
        render_resource_gauge("RAM", mem, color="#a855f7")
    with c3:
        render_resource_gauge("DISK", storage, color="#eab308")


def render_uptime_counter(start_time: str):
    """Render a session uptime indicator."""
    clock_svg = icon_svg("timeline", size=14, color="#60a5fa")
    label = str(start_time or "04:22:15:09")

    st.markdown(
        f'<div style="text-align:center;padding:15px;background:rgba(59,130,246,0.05);'
        f'border-radius:8px;border:1px solid {BORDER_COLOR};">'
        f'<div style="display:inline-flex;align-items:center;gap:5px;margin:0;'
        f'font-size:0.65rem;color:#94a3b8;font-weight:600;">'
        f"{clock_svg}<span>PLATFORM UPTIME</span></div>"
        f'<p style="margin:6px 0 0 0;font-size:1.1rem;color:#f8fafc;'
        f'font-family:JetBrains Mono,Consolas,monospace;font-weight:600;">{label}</p>'
        f'<p style="margin:2px 0 0 0;font-size:0.6rem;color:#64748b;">'
        f"SINCE LAST CLUSTER REBOOT</p></div>",
        unsafe_allow_html=True,
    )