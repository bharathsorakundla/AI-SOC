import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from typing import Optional


# ==========================================================
# LIVE STATUS INDICATOR
# ==========================================================

def render_live_sync_indicator():
    st.markdown("""
<style>
.live-sync{
position:fixed;
top:12px;
right:20px;
background:#111827;
padding:6px 12px;
border-radius:20px;
color:#22c55e;
font-size:11px;
font-weight:bold;
z-index:99999;
}
</style>

<div class="live-sync">
🟢 LIVE SYNC
</div>
""", unsafe_allow_html=True)

# ==========================================================
# KPI CARD
# ==========================================================

def render_kpi_card(
    title,
    value,
    delta=None,
    icon="🛡️",
    is_critical=False,
):

    border = "#ef4444" if is_critical else "#334155"

    with st.container(border=True):

        col1, col2 = st.columns([5,1])

        with col1:

            st.markdown(
                f"""
<div style="
font-size:14px;
font-weight:600;
color:#CBD5E1;
">
{title}
</div>
""",
                unsafe_allow_html=True,
            )

        with col2:

            st.markdown(
                f"""
<div style="
text-align:right;
font-size:30px;
">
{icon}
</div>
""",
                unsafe_allow_html=True,
            )

        st.markdown(
            f"""
<div style="
font-size:46px;
font-weight:700;
color:white;
margin-top:10px;
margin-bottom:10px;
line-height:1.1;
word-break:break-word;
">
{value}
</div>
""",
            unsafe_allow_html=True,
        )

        if delta:

            color = "#22c55e"

            st.markdown(
                f"""
<div style="
display:inline-block;
padding:6px 12px;
border-radius:18px;
background:rgba(34,197,94,.15);
border:1px solid {color};
color:{color};
font-size:12px;
font-weight:700;
">
↑ {delta}
</div>
""",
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

            title={
                "text":title,
                "font":{
                    "size":15,
                    "color":"#CBD5E1"
                }
            },

            gauge={

                "axis":{
                    "range":[0,100]
                },

                "bar":{
                    "color":color
                },

                "bgcolor":"rgba(0,0,0,0)",

                "steps":[
                    {
                        "range":[0,100],
                        "color":"rgba(51,65,85,.2)"
                    }
                ]
            }

        )

    )

    fig.update_layout(

        paper_bgcolor="rgba(0,0,0,0)",

        font=dict(color="#F8FAFC"),

        height=210,

        margin=dict(
            l=20,
            r=20,
            t=40,
            b=20
        )

    )

    st.plotly_chart(
        fig,
        width="stretch",
        key=key
    )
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

                    label=[
                        source,
                        "Network",
                        target,
                        action,
                    ],

                    color=[
                        "#3b82f6",
                        "#94a3b8",
                        "#ef4444",
                        "#f97316",
                    ],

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

    st.plotly_chart(
        fig,
        width="stretch",
        key=key,
    )


# ==========================================================
# INCIDENT TIMELINE
# ==========================================================

def render_incident_timeline(events: list):

    for event in events:

        st.markdown(
            f"""
<div style="
padding-left:18px;
border-left:2px solid #334155;
margin-bottom:20px;
position:relative;
">

<div style="
position:absolute;
left:-6px;
top:2px;
width:10px;
height:10px;
border-radius:50%;
background:#3b82f6;
">
</div>

<p style="
margin:0;
font-size:12px;
color:#94a3b8;
">
{event['timestamp']}
</p>

<p style="
margin:4px 0;
font-size:14px;
font-weight:600;
color:white;
">
{event['action']}
</p>

<p style="
margin:0;
font-size:12px;
color:#64748b;
">
{event.get('details','')}
</p>

</div>
""",
            unsafe_allow_html=True,
        )


# ==========================================================
# EMPTY STATE
# ==========================================================

def render_empty_state(
    message="Telemetry Offline",
    sub="Awaiting data...",
):

    st.markdown(
        f"""
<div style="
text-align:center;
padding:45px;
border:1px dashed #334155;
border-radius:14px;
background:rgba(30,41,59,.2);
">

<div style="font-size:42px;">
📡
</div>

<h4 style="color:white;">
{message}
</h4>

<p style="color:#94a3b8;">
{sub}
</p>

</div>
""",
        unsafe_allow_html=True,
    )


# ==========================================================
# SEVERITY CHIP
# ==========================================================

def severity_chip(level: int):

    if level >= 13:
        color = "#ef4444"
        text = f"CRITICAL {level}"

    elif level >= 10:
        color = "#f97316"
        text = f"HIGH {level}"

    elif level >= 7:
        color = "#eab308"
        text = f"MEDIUM {level}"

    elif level >= 4:
        color = "#22c55e"
        text = f"LOW {level}"

    else:
        color = "#3b82f6"
        text = f"INFO {level}"

    st.markdown(
        f"""
<div style="
display:inline-block;
padding:5px 12px;
border-radius:8px;
background:{color}22;
border:1px solid {color};
color:{color};
font-size:12px;
font-weight:700;
">
{text}
</div>
""",
        unsafe_allow_html=True,
    )


# ==========================================================
# LOADING SKELETON
# ==========================================================

def loading_skeleton(lines=5):

    for _ in range(lines):

        st.markdown(
            """
<div style="
height:18px;
background:#1e293b;
border-radius:6px;
margin-bottom:8px;
">
</div>
""",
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
                f"""
<div style="
background:#0f172a;
border:1px solid #334155;
border-radius:10px;
padding:12px;
text-align:center;
font-weight:600;
color:white;
">
{tech}
</div>
""",
                unsafe_allow_html=True,
            )