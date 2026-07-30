import streamlit as st
import pandas as pd
from typing import List, Dict, Any
from dashboard.config import THEME_ACCENT, BORDER_COLOR, CARD_BG

# =============================================================================
# MITRE ATT&CK VISUALIZATION COMPONENTS
# =============================================================================

def render_mitre_matrix(observed_techniques: List[Dict[str, Any]]):
    """
    Renders a professional, compact MITRE ATT&CK Matrix grid.
    observed_techniques: List of dicts with {'tactic': str, 'technique': str, 'id': str}
    """
    if not observed_techniques:
        st.caption("No MITRE TTPs mapped for this context.")
        return

    # 1. Define Standard Tactics (Enterprise Matrix Order)
    tactics_order = [
        "Initial Access", "Execution", "Persistence", "Privilege Escalation", 
        "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", 
        "Collection", "Command and Control", "Exfiltration", "Impact"
    ]

    # 2. Group observed techniques by tactic
    matrix_data = {tactic: [] for tactic in tactics_order}
    for tech in observed_techniques:
        tactic = tech.get('tactic')
        if tactic in matrix_data:
            matrix_data[tactic].append(tech)

    # 3. Custom CSS for the Matrix
    st.markdown(f"""
        <style>
        .mitre-header {{
            background: rgba(59, 130, 246, 0.1);
            border: 1px solid {THEME_ACCENT};
            padding: 8px;
            text-align: center;
            border-radius: 4px;
            min-height: 45px;
            display: flex;
            align-items: center;
            justify-content: center;
        }}
        .mitre-header span {{
            font-size: 0.65rem;
            font-weight: 800;
            color: {THEME_ACCENT};
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        .mitre-cell {{
            background: #1e293b;
            border: 1px solid {BORDER_COLOR};
            padding: 6px;
            margin-top: 4px;
            border-radius: 3px;
            font-size: 0.7rem;
            color: #cbd5e1;
            transition: background 0.2s;
        }}
        .mitre-cell:hover {{
            background: #334155;
            border-color: {THEME_ACCENT};
        }}
        .active-tech {{
            border-left: 3px solid {THEME_ACCENT} !important;
            color: #f8fafc;
            background: rgba(59, 130, 246, 0.05);
        }}
        </style>
    """, unsafe_allow_html=True)

    # 4. Render Grid (3 tactics per row for responsive dashboard feel)
    rows = [tactics_order[i:i + 3] for i in range(0, len(tactics_order), 3)]
    
    for row in rows:
        cols = st.columns(3)
        for i, tactic_name in enumerate(row):
            with cols[i]:
                # Header
                st.markdown(f"""
                    <div class="mitre-header">
                        <span>{tactic_name}</span>
                    </div>
                """, unsafe_allow_html=True)
                
                # Techniques
                techs = matrix_data.get(tactic_name, [])
                if not techs:
                    st.markdown('<div class="mitre-cell" style="opacity: 0.3; font-style: italic;">No detections</div>', unsafe_allow_html=True)
                else:
                    for t in techs:
                        st.markdown(f"""
                            <div class="mitre-cell active-tech">
                                <b>{t.get('id', 'T0000')}</b><br>{t.get('technique', 'Unknown')}
                            </div>
                        """, unsafe_allow_html=True)

def render_technique_intelligence_card(tech_id: str, name: str, description: str):
    """
    Renders a detailed reference card for a specific technique.
    """
    st.markdown(f"""
        <div class="soc-card" style="border-left: 4px solid {THEME_ACCENT};">
            <div style="display: flex; justify-content: space-between; align-items: start;">
                <h4 style="margin: 0; color: #f8fafc;">{name}</h4>
                <code style="background: rgba(59, 130, 246, 0.1); color: {THEME_ACCENT}; font-weight: 700;">{tech_id}</code>
            </div>
            <p style="font-size: 0.85rem; color: #94a3b8; margin-top: 10px; line-height: 1.5;">
                {description}
            </p>
            <div style="margin-top: 15px; display: flex; gap: 10px;">
                <span style="font-size: 0.7rem; color: {THEME_ACCENT}; border: 1px solid {THEME_ACCENT}33; padding: 2px 8px; border-radius: 4px;">REFERENCE: MITRE ATT&CK</span>
                <span style="font-size: 0.7rem; color: #22c55e; border: 1px solid #22c55e33; padding: 2px 8px; border-radius: 4px;">VALIDATED BY WAZUH</span>
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_tactic_summary_pills(tactics: List[str]):
    """
    Renders observed tactics as a clean horizontal list of enterprise pills.
    """
    if not tactics: return
    
    pills_html = ""
    for t in tactics:
        pills_html += f"""
            <span style="background: rgba(59, 130, 246, 0.1); color: {THEME_ACCENT}; 
            border: 1px solid {THEME_ACCENT}40; padding: 4px 12px; border-radius: 20px; 
            font-size: 0.7rem; font-weight: 700; margin-right: 8px;">
                {t.upper()}
            </span>
        """
    st.markdown(f'<div style="margin: 10px 0;">{pills_html}</div>', unsafe_allow_html=True)