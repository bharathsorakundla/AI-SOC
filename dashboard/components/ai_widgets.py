import time
from typing import Callable, List

import streamlit as st

from dashboard.config import BORDER_COLOR, THEME_ACCENT
from icons import icon_svg

# =============================================================================
# SOC COPILOT UI COMPONENTS
# =============================================================================

TYPING_CSS = (
    "<style>"
    "@keyframes copilotBlink{0%{opacity:0.2;}20%{opacity:1;}100%{opacity:0.2;}}"
    ".copilot-dot{width:8px;height:8px;background:#3b82f6;border-radius:50%;"
    "animation:copilotBlink 1.4s infinite both;}"
    ".copilot-dot-d2{animation-delay:0.2s;}"
    ".copilot-dot-d3{animation-delay:0.4s;}"
    "</style>"
)


def render_copilot_header():
    """Render a professional branding header for the AI Assistant."""
    shield_svg = icon_svg("shield", size=24, color="#FFFFFF")
    st.markdown(
        f'<div style="display:flex;align-items:center;gap:15px;margin-bottom:20px;">'
        f'<div style="background:{THEME_ACCENT};padding:10px;border-radius:12px;'
        f'box-shadow:0 0 15px {THEME_ACCENT}44;display:inline-flex;align-items:center;">'
        f'{shield_svg}</div>'
        f'<div>'
        f'<h2 style="margin:0;font-size:1.5rem;">SOC Copilot</h2>'
        f'<p style="margin:0;font-size:0.8rem;color:#94a3b8;">'
        f'Enterprise AI Assistant | Grounded in SIEM Telemetry</p>'
        f'</div></div>',
        unsafe_allow_html=True,
    )


def render_grounding_context(incident_id: str, host: str, alerts_count: int):
    """Render a 'Context Lock' indicator showing the active grounding data."""
    target_svg = icon_svg("mitre", size=16, color=THEME_ACCENT)
    st.markdown(
        f'<div style="background:rgba(59,130,246,0.05);border:1px solid {THEME_ACCENT}44;'
        f'padding:12px 20px;border-radius:8px;margin-bottom:20px;'
        f'display:flex;align-items:center;gap:20px;flex-wrap:wrap;">'
        f'<div style="display:flex;align-items:center;gap:8px;">'
        f'{target_svg}'
        f'<span style="font-size:0.75rem;font-weight:700;color:#94a3b8;letter-spacing:0.05em;">'
        f'GROUNDING ACTIVE</span></div>'
        f'<div style="height:20px;width:1px;background:{BORDER_COLOR};"></div>'
        f'<div style="font-size:0.8rem;color:#f8fafc;">'
        f'CASE: <b>{incident_id}</b> | HOST: <b>{host}</b> | TELEMETRY: <b>{alerts_count} Events</b>'
        f'</div></div>',
        unsafe_allow_html=True,
    )


def render_ai_reasoning_steps(steps: List[str]):
    """Render the internal thought process of the SOC Copilot as it analyzes data."""
    with st.status("AI Investigative Reasoning", expanded=False) as status:
        for step in steps:
            st.write(f"- {step}")
            time.sleep(0.3)
        status.update(label="Analysis Synchronized", state="complete", expanded=False)


def render_suggested_prompts(prompts: List[str], callback: Callable):
    """Render actionable follow-up buttons for the analyst."""
    search_svg = icon_svg("search", size=14, color="#64748b")
    st.markdown(
        f'<div style="display:flex;align-items:center;gap:6px;font-size:0.75rem;'
        f'color:#64748b;font-weight:600;margin-bottom:8px;">'
        f'{search_svg}<span>SUGGESTED INVESTIGATION STEPS</span></div>',
        unsafe_allow_html=True,
    )

    cols = st.columns(len(prompts))
    for i, prompt in enumerate(prompts):
        with cols[i]:
            if st.button(prompt, key=f"suggest_{i}", use_container_width=True):
                callback(prompt)


def render_evidence_card(title: str, content: str, card_type: str = "info"):
    """Render a specialized card within the chat flow to highlight specific evidence."""
    icon_keys = {
        "info": "reports",
        "warning": "alerts",
        "critical": "shield",
        "mitre": "mitre",
    }
    border_colors = {
        "info": THEME_ACCENT,
        "warning": "#eab308",
        "critical": "#ef4444",
        "mitre": "#a855f7",
    }
    accent = border_colors.get(card_type, THEME_ACCENT)
    card_svg = icon_svg(icon_keys.get(card_type, "reports"), size=14, color=accent)

    st.markdown(
        f'<div style="background:#1e293b;border-left:4px solid {accent};'
        f'padding:15px;border-radius:4px;margin:10px 0;">'
        f'<div style="display:flex;align-items:center;gap:6px;margin:0;'
        f'font-size:0.7rem;font-weight:700;color:{accent};text-transform:uppercase;">'
        f'{card_svg}<span>{title}</span></div>'
        f'<p style="margin:5px 0 0 0;font-size:0.85rem;color:#f1f5f9;">{content}</p>'
        f'</div>',
        unsafe_allow_html=True,
    )


def render_typing_animation():
    """Render a subtle 'AI is typing' CSS animation."""
    st.markdown(TYPING_CSS, unsafe_allow_html=True)
    st.markdown(
        '<div style="display:flex;gap:4px;padding:10px;margin-bottom:20px;">'
        '<div class="copilot-dot"></div>'
        '<div class="copilot-dot copilot-dot-d2"></div>'
        '<div class="copilot-dot copilot-dot-d3"></div>'
        '</div>',
        unsafe_allow_html=True,
    )


def render_copilot_sidebar_metrics(analysis_count: int, tokens_processed: int):
    """Render AI usage statistics in the sidebar."""
    copilot_svg = icon_svg("copilot", size=14, color="#64748b")
    st.sidebar.divider()
    st.sidebar.markdown(
        f'<div style="display:flex;align-items:center;gap:6px;font-size:0.7rem;'
        f'color:#64748b;font-weight:700;margin-bottom:6px;">'
        f'{copilot_svg}<span>AI ENGINE STATS</span></div>',
        unsafe_allow_html=True,
    )
    c1, c2 = st.sidebar.columns(2)
    c1.metric("Analyses", analysis_count)
    c2.metric("Tokens", f"{tokens_processed / 1000:.1f}k")