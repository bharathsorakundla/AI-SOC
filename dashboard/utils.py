from typing import Optional

import plotly.graph_objects as go
import streamlit as st

from icons import SVG_ICONS, icon_svg


# ==========================================================
# LIVE STATUS INDICATOR
# ==========================================================

def render_live_sync_indicator():
    dot_svg = '<span style="width:7px;height:7px;border-radius:50%;background:#22c55e;display:inline-block;"></span>'
    st.markdown(
        f'<div class="live-sync" style="position:fixed;top:12px;right:20px;'
        f'background:#111827;border:1px solid #1e293b;padding:6px 12px;'
        f'border-radius:20px;color:#22c55e;font-size:11px;font-weight:700;'
        f'display:inline-flex;align-items:center;gap:6px;z-index:99999;">'
        f'{dot_svg}<span>LIVE SYNC</span></div>',
        unsafe_allow_html=True,
    )


# ==========================================================
# KPI CARD
# ==========================================================

def render_kpi_card(
    title,
    value,
    delta=None,
    icon="shield",
    is_critical=False,
):
    border_color = "#ef4444" if is_critical else "#334155"
    icon_color = "#f87171" if is_critical else "#60a5fa"

    if isinstance(icon, str) and icon in SVG_ICONS:
        icon_html = icon_svg(icon, size=24, color=icon_color)
    else:
        icon_html = f'<span style="font-size:24px;color:{icon_color};">{icon}</span>'

    delta_html = ""
    if delta:
        delta_color = "#f87171" if is_critical else "#22c55e"
        delta_bg = "rgba(239,68,68,.15)" if is_critical else "rgba(34,197,94,.15)"
        arrow = "!" if is_critical else "↑"
        delta_html = (
            f'<div style="display:inline-block;padding:5px 11px;border-radius:18px;'
            f'background:{delta_bg};border:1px solid {delta_color};color:{delta_color};'
            f'font-size:12px;font-weight:700;">{arrow} {delta}</div>'
        )

    with st.container(border=True):
        st.markdown(
            f'<div style="border-left:3px solid {border_color};padding-left:10px;">'
            f'<div style="display:flex;justify-content:space-between;align-items:center;">'
            f'<span style="font-size:13px;font-weight:600;color:#CBD5E1;">{title}</span>'
            f'<span style="display:inline-flex;align-items:center;">{icon_html}</span>'
            f'</div>'
            f'<div style="font-size:40px;font-weight:700;color:#F8FAFC;'
            f'margin:8px 0;line-height:1.1;word-break:break-word;">{value}</div>'
            f'{delta_html}'
            f'</div>',
            unsafe_allow_html=True,
        )


# ==========================================================
# RISK GAUGE
# ==========================================================

def render_risk_gauge(
    score: int,
    title: str = "Threat Level",
    key: Optional[str] = None,
):
    if score < 30:
        color = "#22c55e"
    elif score < 70:
        color = "#f59e0b"
    else:
        color = "#ef4444"

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            title={"text": title, "font": {"size": 15, "color": "#CBD5E1"}},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": color},
                "bgcolor": "rgba(0,0,0,0)",
                "steps": [{"range": [0, 100], "color": "rgba(51,65,85,.2)"}],
            },
        )
    )

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#F8FAFC"),
        height=210,
        margin=dict(l=20, r=20, t=40, b=20),
    )

    st.plotly_chart(fig, use_container_width=True, key=key)


# ==========================================================
# ATTACK FLOW
# ==========================================================

def render_attack_flow(
    source: str,
    target: str,
    action: str,
    key: Optional[str] = None,
):
    fig = go.Figure(
        data=[
            go.Sankey(
                node=dict(
                    pad=15,
                    thickness=20,
                    label=[source, "Network", target, action],
                    color=["#3b82f6", "#94a3b8", "#ef4444", "#f97316"],
                ),
                link=dict(
                    source=[0, 1, 2],
                    target=[1, 2, 3],
                    value=[1, 1, 1],
                    color="rgba(59,130,246,.25)",
                ),
            )
        ]
    )

    fig.update_layout(
        title="Attack Flow",
        paper_bgcolor="rgba(0,0,0,0)",
        font_color="#F8FAFC",
        height=260,
    )

    st.plotly_chart(fig, use_container_width=True, key=key)


# ==========================================================
# INCIDENT TIMELINE
# ==========================================================

def render_incident_timeline(events: list):
    for event in events:
        st.markdown(
            f'<div style="padding-left:18px;border-left:2px solid #334155;'
            f'margin-bottom:18px;position:relative;">'
            f'<div style="position:absolute;left:-6px;top:2px;width:10px;height:10px;'
            f'border-radius:50%;background:#3b82f6;"></div>'
            f'<p style="margin:0;font-size:12px;color:#94a3b8;">{event["timestamp"]}</p>'
            f'<p style="margin:4px 0;font-size:14px;font-weight:600;color:#F8FAFC;">{event["action"]}</p>'
            f'<p style="margin:0;font-size:12px;color:#64748b;">{event.get("details", "")}</p>'
            f'</div>',
            unsafe_allow_html=True,
        )


# ==========================================================
# EMPTY STATE
# ==========================================================

def render_empty_state(
    message="Telemetry Offline",
    sub="Awaiting data...",
):
    radar_svg = icon_svg("intel", size=34, color="#64748b")
    st.markdown(
        f'<div style="text-align:center;padding:42px;border:1px dashed #334155;'
        f'border-radius:14px;background:rgba(30,41,59,.2);">'
        f'<div style="display:inline-flex;margin-bottom:10px;">{radar_svg}</div>'
        f'<h4 style="color:#F8FAFC;margin:0 0 6px 0;">{message}</h4>'
        f'<p style="color:#94a3b8;margin:0;">{sub}</p>'
        f'</div>',
        unsafe_allow_html=True,
    )


# ==========================================================
# SEVERITY CHIP
# ==========================================================

def severity_chip(level: int):
    if level >= 13:
        color, text = "#ef4444", f"CRITICAL {level}"
    elif level >= 10:
        color, text = "#f97316", f"HIGH {level}"
    elif level >= 7:
        color, text = "#eab308", f"MEDIUM {level}"
    elif level >= 4:
        color, text = "#22c55e", f"LOW {level}"
    else:
        color, text = "#3b82f6", f"INFO {level}"

    st.markdown(
        f'<div style="display:inline-block;padding:5px 12px;border-radius:8px;'
        f'background:{color}22;border:1px solid {color};color:{color};'
        f'font-size:12px;font-weight:700;">{text}</div>',
        unsafe_allow_html=True,
    )


# ==========================================================
# LOADING SKELETON
# ==========================================================

def loading_skeleton(lines=5):
    for _ in range(lines):
        st.markdown(
            '<div style="height:18px;background:#1e293b;border-radius:6px;margin-bottom:8px;"></div>',
            unsafe_allow_html=True,
        )


# ==========================================================
# MITRE WIDGET
# ==========================================================

def render_mitre_widget(techniques):
    if not techniques:
        st.info("No MITRE ATT&CK techniques available.")
        return

    cols = st.columns(len(techniques))
    for col, tech in zip(cols, techniques):
        with col:
            st.markdown(
                f'<div style="background:#0f172a;border:1px solid #334155;'
                f'border-radius:10px;padding:12px;text-align:center;'
                f'font-weight:600;color:#F8FAFC;">{tech}</div>',
                unsafe_allow_html=True,
            )