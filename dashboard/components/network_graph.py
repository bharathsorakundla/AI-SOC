import plotly.graph_objects as go
import streamlit as st
import pandas as pd
import math
from typing import List, Dict, Any, Optional
from dashboard.config import THEME_ACCENT, SEVERITY_COLORS, BORDER_COLOR

# =============================================================================
# RELATIONAL NETWORK & TOPOLOGY VISUALIZERS
# =============================================================================

def render_blast_radius_graph(center_node: str, related_nodes: List[Dict[str, str]], title: str = "Incident Blast Radius"):
    """
    Renders a professional node-link graph showing relationships between 
    a core asset and various indicators or sub-events.
    related_nodes: List of {'label': str, 'type': str, 'severity': int}
    """
    if not related_nodes:
        st.caption("Insufficient relational data to map blast radius.")
        return

    # 1. Initialize Node Coordinates (Center + Circular Layout)
    node_x = [0]
    node_y = [0]
    node_text = [center_node.upper()]
    node_color = [THEME_ACCENT]
    node_symbol = ['square']
    node_size = [35]
    
    edge_x = []
    edge_y = []

    # 2. Calculate Edge and Node positions
    for i, node in enumerate(related_nodes):
        # Evenly space nodes in a circle
        angle = (2 * math.pi * i) / len(related_nodes)
        x, y = math.cos(angle), math.sin(angle)
        
        node_x.append(x)
        node_y.append(y)
        node_text.append(f"{node.get('type', 'IOC').upper()}: {node.get('label', 'Unknown')}")
        
        # Color based on node severity
        sev = int(node.get('severity', 0))
        n_color = SEVERITY_COLORS["CRITICAL"] if sev >= 13 else SEVERITY_COLORS["HIGH"] if sev >= 10 else "#94a3b8"
        node_color.append(n_color)
        node_symbol.append('circle')
        node_size.append(25)
        
        # Build edges (lines from center to satellite)
        edge_x.extend([0, x, None])
        edge_y.extend([0, y, None])

    # 3. Create Edge Trace (Lines)
    edge_trace = go.Scatter(
        x=edge_x, y=edge_y,
        line=dict(width=1, color='#334155'),
        hoverinfo='none',
        mode='lines'
    )

    # 4. Create Node Trace (Markers)
    node_trace = go.Scatter(
        x=node_x, y=node_y,
        mode='markers+text',
        hoverinfo='text',
        text=node_text,
        textposition="bottom center",
        textfont=dict(size=9, color="#94a3b8"),
        marker=dict(
            symbol=node_symbol,
            showscale=False,
            color=node_color,
            size=node_size,
            line=dict(width=2, color='#0f172a')
        )
    )

    # 5. Assemble Layout
    fig = go.Figure(data=[edge_trace, node_trace],
                 layout=go.Layout(
                    title={
                        'text': title.upper(),
                        'y': 0.98, 'x': 0.5, 'xanchor': 'center', 'yanchor': 'top',
                        'font': {'size': 12, 'color': '#64748b', 'family': 'Inter'}
                    },
                    showlegend=False,
                    hovermode='closest',
                    margin=dict(b=20, l=5, r=5, t=40),
                    xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                    yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                    paper_bgcolor='rgba(0,0,0,0)',
                    plot_bgcolor='rgba(0,0,0,0)',
                    height=400
                ))

    st.plotly_chart(fig, width="stretch", config={'displayModeBar': False})

def render_threat_actor_attribution_graph(attacker_ip: str, target_hosts: List[str], techniques: List[str]):
    """
    Visualizes a multi-tier relationship between an Attacker, the victims, and the TTPs used.
    """
    fig = go.Figure()

    # Define 3 horizontal tiers: Attacker (L) -> Victim (M) -> TTP (R)
    # Tier 1: Attacker
    fig.add_trace(go.Scatter(
        x=[0], y=[0.5], mode='markers+text',
        name='Attacker', text=[attacker_ip], textposition="top center",
        marker=dict(size=40, color=SEVERITY_COLORS["CRITICAL"], symbol='diamond')
    ))

    # Tier 2: Hosts
    host_y = [i / (len(target_hosts) + 1) for i in range(1, len(target_hosts) + 1)]
    fig.add_trace(go.Scatter(
        x=[1] * len(target_hosts), y=host_y, mode='markers+text',
        name='Victims', text=target_hosts, textposition="middle right",
        marker=dict(size=30, color=THEME_ACCENT, symbol='square')
    ))

    # Tier 3: Techniques
    ttp_y = [i / (len(techniques) + 1) for i in range(1, len(techniques) + 1)]
    fig.add_trace(go.Scatter(
        x=[2] * len(techniques), y=ttp_y, mode='markers+text',
        name='TTPs', text=techniques, textposition="middle right",
        marker=dict(size=20, color="#94a3b8", symbol='triangle-up')
    ))

    # Add logical flow lines
    for hy in host_y:
        # Attacker to Host
        fig.add_annotation(dict(ax=0.05, ay=0.5, x=0.95, y=hy, xref="x", yref="y", axref="x", ayref="y",
                               showarrow=True, arrowhead=2, arrowsize=1, arrowwidth=1, arrowcolor="#334155"))
        for ty in ttp_y:
            # Host to TTP
            fig.add_annotation(dict(ax=1.05, ay=hy, x=1.95, y=ty, xref="x", yref="y", axref="x", ayref="y",
                                   showarrow=True, arrowhead=2, arrowsize=1, arrowwidth=1, arrowcolor="#334155"))

    fig.update_layout(
        title={'text': "ATTRIBUTION TOPOLOGY", 'font': {'size': 12, 'color': '#64748b'}},
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        showlegend=False,
        height=300,
        margin=dict(l=50, r=150, t=50, b=50),
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.5, 2.5]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[0, 1])
    )

    st.plotly_chart(fig, width="stretch", config={'displayModeBar': False})

def render_incident_process_tree(process_data: List[Dict[str, Any]]):
    """
    Renders a vertical hierarchy tree showing process parent-child relationships.
    """

    with st.container(border=True):

        st.caption("Forensic Process Lineage Tree")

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

        st.plotly_chart(
            fig,
            width="stretch",
            config={"displayModeBar": False},
        )