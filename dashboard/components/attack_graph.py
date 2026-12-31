import math
from typing import List

import plotly.graph_objects as go
import streamlit as st

from dashboard.config import ACCENT_BLUE, SEVERITY_COLORS

# =============================================================================
# ATTACK TOPOLOGY & FLOW VISUALIZERS
# =============================================================================


def render_attack_flow(source: str, target: str, action: str, severity: int = 10):
    """Render a Sankey Diagram representing a 3-stage attack flow."""
    flow_color = "rgba(59, 130, 246, 0.2)"
    if severity >= 13:
        flow_color = "rgba(239, 68, 68, 0.3)"
    elif severity >= 10:
        flow_color = "rgba(249, 115, 22, 0.3)"

    labels = [source, target, action]
    target_color = SEVERITY_COLORS["CRITICAL"] if severity >= 13 else "#f8fafc"

    fig = go.Figure(
        data=[
            go.Sankey(
                node=dict(
                    pad=20,
                    thickness=15,
                    line=dict(color="#1e293b", width=1),
                    label=[label.upper() for label in labels],
                    color=[ACCENT_BLUE, "#94a3b8", target_color],
                    customdata=[
                        "Originating Indicator",
                        "Compromised Asset",
                        "Adversary Objective",
                    ],
                    hovertemplate="%{label}<br>%{customdata}<extra></extra>",
                ),
                link=dict(
                    source=[0, 1],
                    target=[1, 2],
                    value=[1, 1],
                    color=flow_color,
                    hovertemplate=f"Path Severity: {severity}<extra></extra>",
                ),
            )
        ]
    )

    fig.update_layout(
        title={
            "text": "INCIDENT PROPAGATION PATH",
            "y": 0.95,
            "x": 0.5,
            "xanchor": "center",
            "yanchor": "top",
            "font": {"size": 12, "color": "#64748b", "family": "Inter"},
        },
        font=dict(size=10, color="#f8fafc"),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=260,
        margin=dict(l=10, r=10, t=40, b=10),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_ioc_relationship_graph(incident_id: str, iocs: List[str], agent_name: str):
    """Render a directed relationship graph of IOCs orbiting an incident and agent."""
    if not iocs:
        return

    node_x = [0.0]
    node_y = [0.0]
    node_text = [f"CASE: {incident_id} ({agent_name})"]
    node_color = [ACCENT_BLUE]

    edge_x = []
    edge_y = []

    for i, ioc in enumerate(iocs):
        angle = (2 * math.pi * i) / len(iocs)
        x = math.cos(angle)
        y = math.sin(angle)

        node_x.append(x)
        node_y.append(y)
        node_text.append(ioc)
        node_color.append("#ef4444")

        edge_x.extend([0.0, x, None])
        edge_y.extend([0.0, y, None])

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line=dict(width=1, color="#334155"),
        hoverinfo="none",
        mode="lines",
    )

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text",
        hoverinfo="text",
        text=node_text,
        textposition="bottom center",
        marker=dict(
            showscale=False,
            color=node_color,
            size=25,
            line=dict(width=2, color="#0f172a"),
        ),
    )

    fig = go.Figure(
        data=[edge_trace, node_trace],
        layout=go.Layout(
            title={
                "text": "IOC RELATIONSHIP TOPOLOGY",
                "y": 0.95,
                "x": 0.5,
                "xanchor": "center",
                "yanchor": "top",
                "font": {"size": 12, "color": "#64748b", "family": "Inter"},
            },
            showlegend=False,
            hovermode="closest",
            margin=dict(b=20, l=5, r=5, t=40),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
        ),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_kill_chain_visual(tactics: List[str]):
    """Render a progress-based visualization of the Lockheed Martin / MITRE Kill Chain."""
    all_stages = ["Access", "Execution", "Persistence", "PrivEsc", "Evasion", "C2", "Exfil"]
    active_mask = [any(stage.lower() in t.lower() for t in tactics) for stage in all_stages]

    fig = go.Figure()

    fig.add_trace(
        go.Scatter(
            x=all_stages,
            y=[1] * len(all_stages),
            mode="lines+markers",
            line=dict(color="#1e293b", width=4),
            marker=dict(size=12, color="#1e293b"),
        )
    )

    active_x = [stage for stage, is_active in zip(all_stages, active_mask) if is_active]
    if active_x:
        fig.add_trace(
            go.Scatter(
                x=active_x,
                y=[1] * len(active_x),
                mode="markers",
                marker=dict(
                    size=18,
                    color=ACCENT_BLUE,
                    line=dict(width=4, color="rgba(59, 130, 246, 0.2)"),
                ),
            )
        )

    fig.update_layout(
        title={
            "text": "ADVERSARY KILL-CHAIN PROGRESSION",
            "y": 0.85,
            "x": 0.5,
            "xanchor": "center",
            "yanchor": "top",
            "font": {"size": 11, "color": "#64748b", "family": "Inter"},
        },
        height=150,
        margin=dict(l=40, r=40, t=60, b=20),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        showlegend=False,
        xaxis=dict(
            showgrid=False,
            zeroline=False,
            showticklabels=True,
            tickfont=dict(size=9, color="#94a3b8"),
        ),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[0.8, 1.2]),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})