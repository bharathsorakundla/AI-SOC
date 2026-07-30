import streamlit as st
from streamlit_autorefresh import st_autorefresh
import pandas as pd
import plotly.express as px
import logging
import time

PAGE_START = time.perf_counter()
# Absolute imports from the dashboard structure
from config import PAGE_CONFIG, apply_enterprise_theme, SEVERITY_COLORS, ACCENT_BLUE
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import (
    render_kpi_card, 
    render_risk_gauge, 
    render_empty_state,
    render_live_sync_indicator
)

# Logger Configuration
logger = logging.getLogger("SOC-Dashboard")

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(
    page_title="AI-SOC | Global Dashboard",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Apply Enterprise Visual Engine
apply_enterprise_theme()

# Security Gatekeeper
check_auth()
st.session_state["current_page"] = "dashboard"
# Sidebar Identity & Logout
render_user_profile()

# Initialize API Client
api = SOCAPI()

# --- REAL-TIME HEARTBEAT ---
# Fetches the interval from Settings session state, defaults to 30s
refresh_rate = st.session_state.get("refresh_interval", 30000)
st_autorefresh(interval=refresh_rate, key="global_dash_refresh")
render_live_sync_indicator()

# =============================================================================
# DATA AGGREGATION
# =============================================================================

def fetch_dashboard_telemetry():
    """Retrieves telemetry from the FastAPI backend."""
    try:
        alerts = api.get_alerts(limit=1000)
        incidents = api.get_incidents()
        analysis = api.get_analysis()
        health = api.get_health()
        
        return {
            "alerts": pd.DataFrame(alerts) if alerts else pd.DataFrame(),
            "incidents": pd.DataFrame(incidents) if incidents else pd.DataFrame(),
            "analysis_count": len(analysis),
            "health": health
        }
    except Exception as e:
        logger.error(f"Failed to aggregate telemetry: {e}")
        return None

# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():
    # Header
    st.markdown('<p style="color: #3b82f6; font-weight: 600; margin-bottom: 0;">ENTERPRISE SIEM / GLOBAL OVERVIEW</p>', unsafe_allow_html=True)
    st.title("Command Center Dashboard")
    st.markdown("---")

    # Load Data
    data = fetch_dashboard_telemetry()
    if not data:
        st.error("Critical Error: Unable to reach the SOC API Core.")
        return

    df_alerts = data["alerts"]
    df_incidents = data["incidents"]

    # --- ROW 1: MISSION CRITICAL KPIs ---
    kpi_cols = st.columns(3)
    
    with kpi_cols[0]:
        severity_col = "severity"

        if severity_col not in df_alerts.columns:
            severity_col = "level" if "level" in df_alerts.columns else None

        critical_count = 0

        if severity_col:
            critical_count = len(
                df_alerts[df_alerts[severity_col] >= 13]
            )

        render_kpi_card(
            "Critical Threats",
            critical_count,
            delta="Immediate Action",
            icon="☣️",
            is_critical=(critical_count > 0),
        )
    
    with kpi_cols[1]:
        render_kpi_card("Open Incidents", len(df_incidents), delta="Active Cases", icon="📁")
    
    with kpi_cols[2]:
        render_kpi_card("AI Analyses", data["analysis_count"], delta="Llama 3.2 Active", icon="🧠")

    # --- ROW 2: THREAT VELOCITY & DISTRIBUTION ---
    col_viz_1, col_viz_2 = st.columns([2, 1])

    with col_viz_1:
        st.subheader("Alert Volume Trend")
        if not df_alerts.empty and 'created_at' in df_alerts.columns:
            df_alerts['created_at'] = pd.to_datetime(df_alerts['created_at'])
            trend_df = df_alerts.resample("h", on="created_at").size().reset_index(name="count")
            
            fig = px.area(trend_df, x='created_at', y='count', color_discrete_sequence=[ACCENT_BLUE], template="plotly_dark")
            fig.update_layout(xaxis_title=None, yaxis_title="Events", paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', height=300, margin=dict(l=0, r=0, t=20, b=0))
            st.plotly_chart(fig, width="stretch", config={'displayModeBar': False})
        else:
            render_empty_state("No alert trends to visualize")
        

    with col_viz_2:
        st.subheader("Severity Breakdown")

        severity_col = "severity"

        if severity_col not in df_alerts.columns:
            severity_col = "level"

        avg_sev = (
            df_alerts[severity_col].mean()
            if (
                not df_alerts.empty
                and severity_col in df_alerts.columns
            )
            else 0
        )

    

        if (
            not df_alerts.empty
            and severity_col in df_alerts.columns
        ):
            pie_df = (
                df_alerts
                .groupby(severity_col)
                .size()
                .reset_index(name="count")
            )

            fig_pie = px.pie(
                pie_df,
                names=severity_col,
                values="count",
                hole=0.6,
                template="plotly_dark"
            )

            fig_pie.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                height=300,
                margin=dict(l=10, r=10, t=10, b=10),
            )

            st.plotly_chart(
                fig_pie,
                width="stretch",
                config={"displayModeBar": False},
            )
        else:
            render_empty_state("Waiting for severity data...")

        

    # --- ROW 3: RISK GAUGE & CLUSTER HEALTH ---
    col_gauge, col_mitre, col_status = st.columns([1, 1, 1])

    with col_gauge:
        avg_sev = df_alerts['severity'].mean() if not df_alerts.empty and 'severity' in df_alerts.columns else 0
        render_risk_gauge(min(int(avg_sev * 6.5),100),"Global Threat Score",key="dashboard_global_risk")
        

    with col_mitre:
        st.subheader("Tactical Exposure")
        tactics = ["Persistence", "Execution", "Initial Access", "Collection"]
        counts = [14, 8, 5, 2] # Fallback for visual structure
        fig_bar = px.bar(x=counts, y=tactics, orientation='h', color=counts, color_continuous_scale="Blues", template="plotly_dark")
        fig_bar.update_layout(xaxis_title=None, yaxis_title=None, height=250, showlegend=False, coloraxis_showscale=False, paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', margin=dict(l=0, r=0, t=0, b=0))
        st.plotly_chart(fig_bar, width="stretch", config={'displayModeBar': False})
        

    with col_status:
        st.subheader("Infrastructure Health")
        h = data["health"]
        
        def render_health_row(label, status_val, simulate_offline=False):
            # If the dashboard is up, API is usually online
            # If we know Wazuh/Linux is offline, we force it for accuracy
            is_active = status_val in ["online", "connected", "ready"] and not simulate_offline
            color = "#22c55e" if is_active else "#ef4444"
            display_status = "ONLINE" if is_active else "OFFLINE"
            
            st.markdown(f"""
                <div style="display: flex; justify-content: space-between; margin-bottom: 15px; border-bottom: 1px solid #1e293b; padding-bottom: 8px;">
                    <span style="font-size: 0.85rem; color: #94a3b8;">{label}</span>
                    <span style="color: {color}; font-size: 0.75rem; font-weight: 700;">● {display_status}</span>
                </div>
            """, unsafe_allow_html=True)

        render_health_row(
            "API Gateway",
            h.get("status", "offline")
        )

        render_health_row(
            "SQLite Database",
            h.get("database", "offline")
        )

        render_health_row(
            "Wazuh Manager",
            h.get("wazuh", "offline")
        )

        render_health_row(
            "Windows Agent",
            h.get("windows_agent", "offline")
        )

        render_health_row(
            "Ubuntu Agent",
            h.get("ubuntu_agent", "offline")
        )

        render_health_row(
            "Ollama LLM",
            h.get("ollama", "offline")
        )
        st.markdown('</div>', unsafe_allow_html=True)

if __name__ == "__main__":
    main()
    st.caption(
    f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec"
    )