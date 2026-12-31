import math
from typing import Any, Dict, List

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard.config import SEVERITY_COLORS, THEME_ACCENT
from icons import icon_svg

# =============================================================================
# RELATIONAL NETWORK & TOPOLOGY VISUALIZERS
# =============================================================================


def render_blast_radius_graph(
    center_node: str,
    related_nodes: List[Dict[str, Any]],
    title: str = "Incident Blast Radius",
):
    """Render a node-link graph between a core asset and related indicators."""
    if not related_nodes:
        st.caption("Insufficient relational data to map blast radius.")
        return

    node_x = [0.0]
    node_y = [0.0]
    node_text = [center_node.upper()]
    node_color = [THEME_ACCENT]
    node_symbol = ["square"]
    node_size = [35]

    edge_x = []
    edge_y = []

    total = len(related_nodes)
    for i, node in enumerate(related_nodes):
        angle = (2 * math.pi * i) / total
        x, y = math.cos(angle), math.sin(angle)

        node_x.append(x)
        node_y.append(y)
        node_text.append(f"{str(node.get('type', 'IOC')).upper()}: {node.get('label', 'Unknown')}")

        sev = int(pd.to_numeric(node.get("severity", 0), errors="coerce") or 0)
        if sev >= 13:
            n_color = SEVERITY_COLORS["CRITICAL"]
        elif sev >= 10:
            n_color = SEVERITY_COLORS["HIGH"]
        else:
            n_color = "#94a3b8"

        node_color.append(n_color)
        node_symbol.append("circle")
        node_size.append(25)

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
        textfont=dict(size=9, color="#94a3b8"),
        marker=dict(
            symbol=node_symbol,
            showscale=False,
            color=node_color,
            size=node_size,
            line=dict(width=2, color="#0f172a"),
        ),
    )

    fig = go.Figure(
        data=[edge_trace, node_trace],
        layout=go.Layout(
            title={
                "text": title.upper(),
                "y": 0.98,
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
            height=400,
        ),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_threat_actor_attribution_graph(
    attacker_ip: str,
    target_hosts: List[str],
    techniques: List[str],
):
    """Visualize a 3-tier relationship between an attacker, victims, and TTPs."""
    if not target_hosts and not techniques:
        st.caption("Insufficient attribution data to render topology.")
        return

    fig = go.Figure()

    fig.add_trace(
        go.Scatter(
            x=[0],
            y=[0.5],
            mode="markers+text",
            name="Attacker",
            text=[attacker_ip],
            textposition="top center",
            marker=dict(size=40, color=SEVERITY_COLORS["CRITICAL"], symbol="diamond"),
        )
    )

    host_y = [i / (len(target_hosts) + 1) for i in range(1, len(target_hosts) + 1)]
    if target_hosts:
        fig.add_trace(
            go.Scatter(
                x=[1] * len(target_hosts),
                y=host_y,
                mode="markers+text",
                name="Victims",
                text=target_hosts,
                textposition="middle right",
                marker=dict(size=30, color=THEME_ACCENT, symbol="square"),
            )
        )

    ttp_y = [i / (len(techniques) + 1) for i in range(1, len(techniques) + 1)]
    if techniques:
        fig.add_trace(
            go.Scatter(
                x=[2] * len(techniques),
                y=ttp_y,
                mode="markers+text",
                name="TTPs",
                text=techniques,
                textposition="middle right",
                marker=dict(size=20, color="#94a3b8", symbol="triangle-up"),
            )
        )

    for hy in host_y:
        fig.add_annotation(
            dict(
                ax=0.05,
                ay=0.5,
                x=0.95,
                y=hy,
                xref="x",
                yref="y",
                axref="x",
                ayref="y",
                showarrow=True,
                arrowhead=2,
                arrowsize=1,
                arrowwidth=1,
                arrowcolor="#334155",
            )
        )
        for ty in ttp_y:
            fig.add_annotation(
                dict(
                    ax=1.05,
                    ay=hy,
                    x=1.95,
                    y=ty,
                    xref="x",
                    yref="y",
                    axref="x",
                    ayref="y",
                    showarrow=True,
                    arrowhead=2,
                    arrowsize=1,
                    arrowwidth=1,
                    arrowcolor="#334155",
                )
            )

    fig.update_layout(
        title={"text": "ATTRIBUTION TOPOLOGY", "font": {"size": 12, "color": "#64748b", "family": "Inter"}},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        showlegend=False,
        height=300,
        margin=dict(l=50, r=150, t=50, b=50),
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.5, 2.5]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[0, 1]),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_incident_process_tree(process_data: List[Dict[str, Any]]):
    """Render a hierarchy treemap showing process parent-child relationships."""
    tree_svg = icon_svg("dashboard", size=14, color="#60A5FA")

    with st.container(border=True):
        st.markdown(
            f'<div style="display:flex;align-items:center;gap:6px;font-size:0.78rem;'
            f'color:#94a3b8;font-weight:600;margin-bottom:6px;">'
            f"{tree_svg}<span>Forensic Process Lineage Tree</span></div>",
            unsafe_allow_html=True,
        )

        df = pd.DataFrame(process_data)
        if df.empty:
            st.info("Lineage data unavailable for this process ID.")
            return

        fig = go.Figure(
            go.Treemap(
                labels=df.get("name", []),
                parents=df.get("parent", []),
                marker_colors=[THEME_ACCENT] * len(df),
            )
        )

        fig.update_layout(
            margin=dict(t=0, l=0, r=0, b=0),
            height=200,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
        )

        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})