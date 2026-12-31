from typing import Any, Dict, List

import pandas as pd
import streamlit as st

from dashboard.config import BORDER_COLOR, SEVERITY_COLORS
from icons import icon_svg

# =============================================================================
# CHRONOLOGICAL TIMELINE COMPONENT
# =============================================================================

TIMELINE_CSS = (
    "<style>"
    ".timeline-container{padding-left:20px;margin-top:16px;}"
    ".timeline-item{position:relative;padding-left:30px;padding-bottom:24px;"
    "border-left:2px solid #1e293b;}"
    ".timeline-item:last-child{border-left:2px solid transparent;padding-bottom:0;}"
    ".timeline-marker{position:absolute;left:-7px;top:0;width:12px;height:12px;"
    "border-radius:50%;border:2px solid #0f172a;z-index:2;}"
    ".timeline-content{background:rgba(30,41,59,0.42);"
    f"border:1px solid {BORDER_COLOR};padding:12px 18px;border-radius:8px;margin-top:-5px;}}"
    ".timeline-time{font-family:JetBrains Mono,Consolas,monospace;font-size:0.7rem;"
    "color:#94a3b8;margin:0;text-transform:uppercase;display:flex;align-items:center;gap:6px;}"
    ".timeline-title{font-size:0.9rem;font-weight:700;color:#f8fafc;margin:4px 0;}"
    ".timeline-details{font-size:0.8rem;color:#94a3b8;margin:0;}"
    "</style>"
)


def _severity_color(severity: Any) -> str:
    val = int(pd.to_numeric(severity, errors="coerce") or 0)
    if val >= 13:
        return SEVERITY_COLORS["CRITICAL"]
    if val >= 10:
        return SEVERITY_COLORS["HIGH"]
    if val >= 7:
        return SEVERITY_COLORS["MEDIUM"]
    if val >= 4:
        return SEVERITY_COLORS["LOW"]
    return SEVERITY_COLORS["INFO"]


def render_incident_timeline(events: List[Dict[str, Any]]):
    """Render a vertical security incident timeline from chronological event dicts."""
    if not events:
        st.caption("Temporal sequence analysis unavailable for this case.")
        return

    st.markdown(TIMELINE_CSS, unsafe_allow_html=True)
    st.markdown('<div class="timeline-container">', unsafe_allow_html=True)

    try:
        sorted_events = sorted(events, key=lambda x: str(x.get("timestamp", "")))
    except Exception:
        sorted_events = events

    clock_svg = icon_svg("timeline", size=12, color="#94a3b8")

    for event in sorted_events:
        marker_color = _severity_color(event.get("severity", 0))

        timestamp = str(event.get("timestamp", "N/A"))
        if len(timestamp) > 19:
            timestamp = timestamp[:19].replace("T", " ")

        action = event.get("action", "Undefined Event")
        details = event.get("details", "")

        st.markdown(
            f'<div class="timeline-item">'
            f'<div class="timeline-marker" style="background:{marker_color};'
            f'box-shadow:0 0 8px {marker_color}66;"></div>'
            f'<div class="timeline-content">'
            f'<p class="timeline-time">{clock_svg}<span>{timestamp}</span></p>'
            f'<p class="timeline-title">{action}</p>'
            f'<p class="timeline-details">{details}</p>'
            f"</div></div>",
            unsafe_allow_html=True,
        )

    st.markdown("</div>", unsafe_allow_html=True)


def render_alert_sequence(alerts: List[Dict[str, Any]]):
    """Convert raw alert dicts into timeline events and render them."""
    if not alerts:
        return

    timeline_data = []
    for a in alerts:
        rule_obj = a.get("rule") if isinstance(a.get("rule"), dict) else {}
        agent_obj = a.get("agent") if isinstance(a.get("agent"), dict) else {}

        description = a.get("description") or rule_obj.get("description") or "Unknown Alert"
        agent = a.get("agent_name") or agent_obj.get("name") or "Unknown Agent"
        timestamp = a.get("created_at") or a.get("timestamp") or "N/A"

        timeline_data.append(
            {
                "timestamp": timestamp,
                "action": description,
                "details": f"Source Agent: {agent} | Rule ID: {a.get('rule_id', 'N/A')}",
                "severity": a.get("severity", 0),
            }
        )

    render_incident_timeline(timeline_data)