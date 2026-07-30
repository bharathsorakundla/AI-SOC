import streamlit as st
import time
from typing import List, Dict, Any, Callable
from dashboard.config import THEME_ACCENT, BORDER_COLOR, CARD_BG

# =============================================================================
# SOC COPILOT UI COMPONENTS
# =============================================================================

def render_copilot_header():
    """
    Renders a professional branding header for the AI Assistant.
    """
    st.markdown(f"""
        <div style="display: flex; align-items: center; gap: 15px; margin-bottom: 20px;">
            <div style="background: {THEME_ACCENT}; padding: 10px; border-radius: 12px; box-shadow: 0 0 15px {THEME_ACCENT}44;">
                <span style="font-size: 1.5rem;">🛡️</span>
            </div>
            <div>
                <h2 style="margin: 0; font-size: 1.5rem;">SOC Copilot</h2>
                <p style="margin: 0; font-size: 0.8rem; color: #94a3b8;">Enterprise AI Assistant | Grounded in SIEM Telemetry</p>
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_grounding_context(incident_id: str, host: str, alerts_count: int):
    """
    Renders a 'Context Lock' indicator to show the analyst what data the AI is using.
    """
    st.markdown(f"""
        <div style="background: rgba(59, 130, 246, 0.05); border: 1px solid {THEME_ACCENT}44; 
        padding: 12px 20px; border-radius: 8px; margin-bottom: 20px; display: flex; align-items: center; gap: 20px;">
            <div style="display: flex; align-items: center; gap: 8px;">
                <span style="color: {THEME_ACCENT}; font-size: 1rem;">🎯</span>
                <span style="font-size: 0.75rem; font-weight: 700; color: #94a3b8; letter-spacing: 0.05em;">GROUNDING ACTIVE</span>
            </div>
            <div style="height: 20px; width: 1px; background: {BORDER_COLOR};"></div>
            <div style="font-size: 0.8rem; color: #f8fafc;">
                CASE: <b>{incident_id}</b> | HOST: <b>{host}</b> | TELEMETRY: <b>{alerts_count} Events</b>
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_ai_reasoning_steps(steps: List[str]):
    """
    Renders the 'internal thought process' of the SOC Copilot as it analyzes data.
    """
    with st.status("AI Investigative Reasoning", expanded=False) as status:
        for step in steps:
            st.write(f"● {step}")
            time.sleep(0.3)
        status.update(label="Analysis Synchronized", state="complete", expanded=False)

def render_suggested_prompts(prompts: List[str], callback: Callable):
    """
    Renders actionable 'chips' that the analyst can click to ask follow-up questions.
    """
    st.markdown('<p style="font-size: 0.75rem; color: #64748b; font-weight: 600; margin-bottom: 8px;">SUGGESTED INVESTIGATION STEPS</p>', unsafe_allow_html=True)
    
    # Render prompts as small interactive buttons in a row
    cols = st.columns(len(prompts))
    for i, prompt in enumerate(prompts):
        with cols[i]:
            if st.button(prompt, key=f"suggest_{i}", width="stretch"):
                callback(prompt)

def render_evidence_card(title: str, content: str, type: str = "info"):
    """
    Renders a specialized card within the chat flow to highlight specific evidence.
    """
    icons = {"info": "📄", "warning": "⚠️", "critical": "🚨", "mitre": "🎯"}
    border_colors = {"info": THEME_ACCENT, "warning": "#eab308", "critical": "#ef4444", "mitre": "#a855f7"}
    
    st.markdown(f"""
        <div style="background: #1e293b; border-left: 4px solid {border_colors.get(type, THEME_ACCENT)}; 
        padding: 15px; border-radius: 4px; margin: 10px 0;">
            <p style="margin: 0; font-size: 0.7rem; font-weight: 700; color: {border_colors.get(type, THEME_ACCENT)}; text-transform: uppercase;">
                {icons.get(type, '📄')} {title}
            </p>
            <p style="margin: 5px 0 0 0; font-size: 0.85rem; color: #f1f5f9;">{content}</p>
        </div>
    """, unsafe_allow_html=True)

def render_typing_animation():
    """
    Renders a subtle 'AI is typing' CSS animation.
    """
    st.markdown("""
        <div style="display: flex; gap: 4px; padding: 10px; margin-bottom: 20px;">
            <div class="dot" style="width: 8px; height: 8px; background: #3b82f6; border-radius: 50%; animation: blink 1.4s infinite both;"></div>
            <div class="dot" style="width: 8px; height: 8px; background: #3b82f6; border-radius: 50%; animation: blink 1.4s infinite both 0.2s;"></div>
            <div class="dot" style="width: 8px; height: 8px; background: #3b82f6; border-radius: 50%; animation: blink 1.4s infinite both 0.4s;"></div>
        </div>
        <style>
        @keyframes blink {
            0% { opacity: 0.2; }
            20% { opacity: 1; }
            100% { opacity: 0.2; }
        }
        </style>
    """, unsafe_allow_html=True)

def render_copilot_sidebar_metrics(analysis_count: int, tokens_processed: int):
    """
    Renders AI usage statistics in the sidebar.
    """
    st.sidebar.divider()
    st.sidebar.markdown('<p style="font-size: 0.7rem; color: #64748b; font-weight: 700;">AI ENGINE STATS</p>', unsafe_allow_html=True)
    c1, c2 = st.sidebar.columns(2)
    c1.metric("Analyses", analysis_count)
    c2.metric("Tokens", f"{tokens_processed/1000:.1f}k")