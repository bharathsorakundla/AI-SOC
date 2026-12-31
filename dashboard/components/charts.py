import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.config import ACCENT_BLUE, SEVERITY_COLORS

# =============================================================================
# REUSABLE SOC VISUALIZATION COMPONENTS
# =============================================================================


def render_severity_donut(df: pd.DataFrame):
    """Render a high-density donut chart for severity distribution."""
    if df.empty or "severity" not in df.columns:
        st.caption("No data for severity distribution")
        return

    def get_label(lvl):
        num = pd.to_numeric(lvl, errors="coerce")
        val = 0 if pd.isna(num) else float(num)
        if val >= 13:
            return "Critical"
        if val >= 10:
            return "High"
        if val >= 7:
            return "Medium"
        return "Low"

    df_plot = df.copy()
    df_plot["label"] = df_plot["severity"].apply(get_label)

    fig = px.pie(
        df_plot,
        names="label",
        hole=0.6,
        color="label",
        color_discrete_map={
            "Critical": SEVERITY_COLORS["CRITICAL"],
            "High": SEVERITY_COLORS["HIGH"],
            "Medium": SEVERITY_COLORS["MEDIUM"],
            "Low": SEVERITY_COLORS["LOW"],
        },
        template="plotly_dark",
    )

    fig.update_layout(
        margin=dict(l=10, r=10, t=10, b=10),
        height=300,
        showlegend=True,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.2,
            xanchor="center",
            x=0.5,
            font=dict(color="#cbd5e1", family="Inter"),
        ),
    )
    fig.update_traces(
        textinfo="none",
        hovertemplate="<b>%{label}</b><br>Count: %{value}<extra></extra>",
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_alert_velocity(df: pd.DataFrame):
    """Render an area chart showing alert volume trends over time."""
    if df.empty or "created_at" not in df.columns:
        st.caption("No time-series data available")
        return

    df_plot = df.copy()
    df_plot["created_at"] = pd.to_datetime(df_plot["created_at"], errors="coerce")
    df_plot = df_plot.dropna(subset=["created_at"])
    if df_plot.empty:
        st.caption("No valid timestamps available")
        return

    trend = df_plot.resample("h", on="created_at").size().reset_index(name="count")

    fig = px.area(
        trend,
        x="created_at",
        y="count",
        color_discrete_sequence=[ACCENT_BLUE],
        template="plotly_dark",
    )

    fig.update_layout(
        xaxis_title=None,
        yaxis_title=None,
        height=300,
        margin=dict(l=0, r=0, t=20, b=0),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#cbd5e1", family="Inter"),
        xaxis=dict(showgrid=True, gridcolor="#1e293b", tickfont=dict(color="#64748b", size=10)),
        yaxis=dict(showgrid=True, gridcolor="#1e293b", tickfont=dict(color="#64748b", size=10)),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_mitre_treemap(df: pd.DataFrame):
    """Render a treemap for MITRE ATT&CK tactical exposure."""
    if df.empty or "tactic" not in df.columns or "technique" not in df.columns:
        st.caption("No MITRE TTPs to map")
        return

    heat_df = df.groupby(["tactic", "technique"]).size().reset_index(name="count")

    fig = px.treemap(
        heat_df,
        path=[px.Constant("MITRE Matrix"), "tactic", "technique"],
        values="count",
        color="count",
        color_continuous_scale="Blues",
        template="plotly_dark",
    )

    fig.update_layout(
        margin=dict(t=30, l=0, r=0, b=0),
        height=400,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#cbd5e1", family="Inter"),
        coloraxis_showscale=False,
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_threat_gauge(score: int, title: str):
    """Render a gauge chart for risk scores."""
    clamped = max(0, min(100, int(score)))
    color = (
        SEVERITY_COLORS["LOW"]
        if clamped < 30
        else SEVERITY_COLORS["MEDIUM"]
        if clamped < 70
        else SEVERITY_COLORS["CRITICAL"]
    )

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=clamped,
            domain={"x": [0, 1], "y": [0, 1]},
            title={"text": title, "font": {"size": 14, "color": "#94a3b8"}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#334155"},
                "bar": {"color": color},
                "bgcolor": "rgba(0,0,0,0)",
                "borderwidth": 2,
                "bordercolor": "#1e293b",
                "steps": [{"range": [0, 100], "color": "rgba(51, 65, 85, 0.12)"}],
                "threshold": {
                    "line": {"color": SEVERITY_COLORS["CRITICAL"], "width": 4},
                    "thickness": 0.75,
                    "value": 90,
                },
            },
        )
    )

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#f8fafc", "family": "Inter"},
        height=220,
        margin=dict(l=30, r=30, t=50, b=20),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_agent_activity(df: pd.DataFrame):
    """Render a horizontal bar chart comparing alert volume by host."""
    if df.empty or "agent_name" not in df.columns:
        st.caption("No agent telemetry available")
        return

    agent_counts = df["agent_name"].value_counts().reset_index()
    agent_counts.columns = ["Agent", "Events"]

    fig = px.bar(
        agent_counts,
        x="Events",
        y="Agent",
        orientation="h",
        color="Events",
        color_continuous_scale="Blues",
        template="plotly_dark",
    )

    fig.update_layout(
        xaxis_title=None,
        yaxis_title=None,
        height=250,
        showlegend=False,
        coloraxis_showscale=False,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#cbd5e1", family="Inter"),
        margin=dict(l=0, r=0, t=0, b=0),
        xaxis=dict(showgrid=False, visible=False),
        yaxis=dict(showgrid=False),
    )

    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})