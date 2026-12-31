import streamlit as st

from dashboard.config import SEVERITY_COLORS, THEME_ACCENT
from icons import icon_svg

# =============================================================================
# STANDARDIZED PILL/BADGE COMPONENTS
# =============================================================================


def severity_chip(level: int):
    """Render a high-density colored chip for Wazuh severity levels (0-15)."""
    if level >= 13:
        color, label = SEVERITY_COLORS["CRITICAL"], "CRITICAL"
    elif level >= 10:
        color, label = SEVERITY_COLORS["HIGH"], "HIGH"
    elif level >= 7:
        color, label = SEVERITY_COLORS["MEDIUM"], "MEDIUM"
    elif level >= 4:
        color, label = SEVERITY_COLORS["LOW"], "LOW"
    else:
        color, label = SEVERITY_COLORS["INFO"], "INFO"

    alert_svg = icon_svg("alerts", size=12, color=color)
    st.markdown(
        f'<span style="background:{color}18;color:{color};border:1px solid {color}45;'
        f'padding:2px 10px;border-radius:4px;font-size:0.7rem;font-weight:800;'
        f'letter-spacing:0.05em;display:inline-flex;align-items:center;gap:5px;">'
        f"{alert_svg}<span>{label} {level}</span></span>",
        unsafe_allow_html=True,
    )


def incident_status_badge(status: str):
    """Render status indicators for Case Management lifecycle."""
    status_map = {
        "OPEN": {"bg": "#ef4444", "text": "#ffffff", "icon": "alerts"},
        "INVESTIGATING": {"bg": "#eab308", "text": "#0f172a", "icon": "search"},
        "CONTAINED": {"bg": "#3b82f6", "text": "#ffffff", "icon": "shield"},
        "RESOLVED": {"bg": "#22c55e", "text": "#ffffff", "icon": "check"},
    }

    normalized_status = str(status or "UNKNOWN").upper()
    style = status_map.get(
        normalized_status,
        {"bg": "#334155", "text": "#f8fafc", "icon": "incidents"},
    )
    badge_svg = icon_svg(style["icon"], size=11, color=style["text"])

    st.markdown(
        f'<span style="background:{style["bg"]};color:{style["text"]};'
        f'padding:2px 8px;border-radius:4px;font-size:0.65rem;font-weight:700;'
        f'text-transform:uppercase;display:inline-flex;align-items:center;gap:4px;">'
        f"{badge_svg}<span>{normalized_status}</span></span>",
        unsafe_allow_html=True,
    )


def risk_level_badge(risk_label: str):
    """Render risk assessment badges for Threat Intelligence (IOCs)."""
    risk_map = {
        "HIGH": "#ef4444",
        "MEDIUM": "#f97316",
        "LOW": "#22c55e",
        "UNKNOWN": "#94a3b8",
    }

    normalized = str(risk_label or "UNKNOWN").upper()
    color = risk_map.get(normalized, "#94a3b8")

    st.markdown(
        f'<div style="display:inline-flex;align-items:center;gap:6px;">'
        f'<span style="width:8px;height:8px;background:{color};border-radius:50%;'
        f'box-shadow:0 0 6px {color};display:inline-block;"></span>'
        f'<span style="color:{color};font-size:0.75rem;font-weight:700;">{normalized} RISK</span>'
        f"</div>",
        unsafe_allow_html=True,
    )


def agent_health_badge(status: str):
    """Render status badges for endpoint connectivity status."""
    normalized = str(status or "OFFLINE").upper()
    is_online = normalized in {"ONLINE", "ACTIVE", "CONNECTED", "HEALTHY"}
    color = "#22c55e" if is_online else "#ef4444"
    bg = "rgba(34, 197, 94, 0.12)" if is_online else "rgba(239, 68, 68, 0.12)"
    agent_svg = icon_svg("agents", size=12, color=color)

    st.markdown(
        f'<div style="background:{bg};color:{color};border:1px solid {color}40;'
        f'padding:4px 12px;border-radius:20px;font-size:0.7rem;font-weight:700;'
        f'display:inline-flex;align-items:center;gap:6px;">'
        f'<span style="width:6px;height:6px;background:{color};border-radius:50%;display:inline-block;"></span>'
        f"{agent_svg}<span>{normalized}</span></div>",
        unsafe_allow_html=True,
    )


def format_badge(fmt: str):
    """Render file format indicators for the Reports repository."""
    colors = {
        "PDF": "#f87171",
        "MD": "#60a5fa",
        "JSON": "#fbbf24",
    }
    normalized = str(fmt or "FILE").upper()
    color = colors.get(normalized, "#94a3b8")
    doc_svg = icon_svg("reports", size=11, color=color)

    st.markdown(
        f'<span style="border:1px solid {color}80;color:{color};padding:2px 7px;'
        f'border-radius:4px;font-size:0.62rem;font-weight:600;'
        f'font-family:JetBrains Mono,Consolas,monospace;'
        f'display:inline-flex;align-items:center;gap:4px;">'
        f"{doc_svg}<span>{normalized}</span></span>",
        unsafe_allow_html=True,
    )


def mitre_tactic_badge(tactic: str):
    """Render tactical badges for the MITRE ATT&CK matrix view."""
    mitre_svg = icon_svg("mitre", size=12, color=THEME_ACCENT)
    st.markdown(
        f'<div style="background:rgba(59,130,246,0.1);border-left:3px solid {THEME_ACCENT};'
        f'padding:5px 10px;margin:2px 0;border-radius:0 6px 6px 0;">'
        f'<div style="display:flex;align-items:center;gap:4px;margin:0;'
        f'font-size:0.6rem;color:{THEME_ACCENT};font-weight:700;">'
        f"{mitre_svg}<span>TACTIC</span></div>"
        f'<p style="margin:2px 0 0 0;font-size:0.75rem;color:#f8fafc;font-weight:600;">{tactic}</p>'
        f"</div>",
        unsafe_allow_html=True,
    )