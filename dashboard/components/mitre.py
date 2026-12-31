from typing import Any, Dict, List

import streamlit as st

from dashboard.config import BORDER_COLOR, THEME_ACCENT
from icons import icon_svg

# =============================================================================
# MITRE ATT&CK VISUALIZATION COMPONENTS
# =============================================================================

MITRE_MATRIX_CSS = (
    "<style>"
    ".mitre-header{background:rgba(59,130,246,0.1);border:1px solid #3b82f6;"
    "padding:8px;text-align:center;border-radius:6px;min-height:45px;"
    "display:flex;align-items:center;justify-content:center;gap:6px;}"
    ".mitre-header span{font-size:0.65rem;font-weight:800;color:#60a5fa;"
    "text-transform:uppercase;letter-spacing:0.05em;}"
    ".mitre-cell{background:#1e293b;border:1px solid #1e293b;padding:7px 9px;"
    "margin-top:4px;border-radius:6px;font-size:0.72rem;color:#cbd5e1;"
    "transition:background 0.2s,border-color 0.2s;}"
    ".mitre-cell:hover{background:#334155;border-color:#3b82f6;}"
    ".mitre-cell-empty{opacity:0.4;font-style:italic;}"
    ".active-tech{border-left:3px solid #3b82f6!important;color:#f8fafc;"
    "background:rgba(59,130,246,0.08);}"
    "</style>"
)


def render_mitre_matrix(observed_techniques: List[Dict[str, Any]]):
    """Render a compact MITRE ATT&CK Matrix grid from observed techniques."""
    if not observed_techniques:
        st.caption("No MITRE TTPs mapped for this context.")
        return

    tactics_order = [
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Command and Control",
        "Exfiltration",
        "Impact",
    ]
    tactic_lookup = {t.lower(): t for t in tactics_order}

    matrix_data: Dict[str, List[Dict[str, Any]]] = {t: [] for t in tactics_order}
    for tech in observed_techniques:
        raw_tactic = str(tech.get("tactic") or "").strip().lower()
        canonical = tactic_lookup.get(raw_tactic)
        if canonical:
            matrix_data[canonical].append(tech)

    st.markdown(MITRE_MATRIX_CSS, unsafe_allow_html=True)

    header_svg = icon_svg("mitre", size=13, color="#60a5fa")
    rows = [tactics_order[i : i + 3] for i in range(0, len(tactics_order), 3)]

    for row in rows:
        cols = st.columns(3, gap="small")
        for i, tactic_name in enumerate(row):
            with cols[i]:
                st.markdown(
                    f'<div class="mitre-header">{header_svg}<span>{tactic_name}</span></div>',
                    unsafe_allow_html=True,
                )

                techs = matrix_data.get(tactic_name, [])
                if not techs:
                    st.markdown(
                        '<div class="mitre-cell mitre-cell-empty">No detections</div>',
                        unsafe_allow_html=True,
                    )
                else:
                    for t in techs:
                        tech_id = t.get("id", "T0000")
                        tech_name = t.get("technique", "Unknown")
                        st.markdown(
                            f'<div class="mitre-cell active-tech">'
                            f"<b>{tech_id}</b><br>{tech_name}</div>",
                            unsafe_allow_html=True,
                        )


def render_technique_intelligence_card(tech_id: str, name: str, description: str):
    """Render a detailed reference card for a specific MITRE technique."""
    mitre_svg = icon_svg("mitre", size=12, color=THEME_ACCENT)
    check_svg = icon_svg("check", size=12, color="#22c55e")

    st.markdown(
        f'<div class="soc-card" style="border-left:4px solid {THEME_ACCENT};">'
        f'<div style="display:flex;justify-content:space-between;align-items:start;gap:12px;">'
        f'<h4 style="margin:0;color:#f8fafc;">{name}</h4>'
        f'<code style="background:rgba(59,130,246,0.12);color:{THEME_ACCENT};'
        f'padding:2px 8px;border-radius:4px;font-weight:700;">{tech_id}</code>'
        f'</div>'
        f'<p style="font-size:0.85rem;color:#94a3b8;margin-top:10px;line-height:1.5;">'
        f'{description}</p>'
        f'<div style="margin-top:14px;display:flex;gap:10px;flex-wrap:wrap;">'
        f'<span style="display:inline-flex;align-items:center;gap:5px;font-size:0.7rem;'
        f'color:{THEME_ACCENT};border:1px solid {THEME_ACCENT}33;border:1px solid {BORDER_COLOR};'
        f'padding:2px 8px;border-radius:4px;">{mitre_svg}<span>REFERENCE: MITRE ATT&CK</span></span>'
        f'<span style="display:inline-flex;align-items:center;gap:5px;font-size:0.7rem;'
        f'color:#22c55e;border:1px solid #22c55e33;padding:2px 8px;border-radius:4px;">'
        f'{check_svg}<span>VALIDATED BY WAZUH</span></span>'
        f'</div></div>',
        unsafe_allow_html=True,
    )


def render_tactic_summary_pills(tactics: List[str]):
    """Render observed tactics as a clean horizontal list of pills."""
    if not tactics:
        return

    mitre_svg = icon_svg("mitre", size=12, color=THEME_ACCENT)
    pills_html = "".join(
        f'<span style="background:rgba(59,130,246,0.1);color:{THEME_ACCENT};'
        f'border:1px solid {THEME_ACCENT}40;padding:4px 12px;border-radius:20px;'
        f'font-size:0.7rem;font-weight:700;margin-right:8px;margin-bottom:6px;'
        f'display:inline-flex;align-items:center;gap:5px;">'
        f'{mitre_svg}<span>{str(t).upper()}</span></span>'
        for t in tactics
    )
    st.markdown(f'<div style="margin:10px 0;">{pills_html}</div>', unsafe_allow_html=True)