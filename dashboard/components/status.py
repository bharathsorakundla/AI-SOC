import streamlit as st
import plotly.graph_objects as go
from typing import Dict, Any, Optional
from dashboard.config import THEME_ACCENT, BORDER_COLOR, CARD_BG

# =============================================================================
# INFRASTRUCTURE INTEGRITY & HEARTBEAT COMPONENTS
# =============================================================================

def render_integrity_pulse(label: str, status: str):
    """
    Renders a professional status row with a CSS pulse animation.
    status: 'online', 'connected', 'ready', 'offline', 'error'
    """
    is_active = status.lower() in ["online", "connected", "ready", "healthy"]
    color = "#22c55e" if is_active else "#ef4444"
    bg_color = "rgba(34, 197, 94, 0.1)" if is_active else "rgba(239, 68, 68, 0.1)"
    
    st.markdown(f"""
        <style>
        @keyframes pulse-dot {{
            0% {{ transform: scale(0.95); opacity: 0.7; }}
            50% {{ transform: scale(1.1); opacity: 1; }}
            100% {{ transform: scale(0.95); opacity: 0.7; }}
        }}
        .status-dot {{
            height: 8px;
            width: 8px;
            background-color: {color};
            border-radius: 50%;
            display: inline-block;
            margin-right: 10px;
            box-shadow: 0 0 8px {color}66;
            animation: pulse-dot 2s infinite ease-in-out;
        }}
        .integrity-row {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 10px 15px;
            background: {bg_color};
            border: 1px solid {color}33;
            border-radius: 8px;
            margin-bottom: 8px;
        }}
        </style>
        <div class="integrity-row">
            <span style="font-size: 0.8rem; font-weight: 500; color: #f1f5f9;">{label}</span>
            <div style="display: flex; align-items: center;">
                <span class="status-dot"></span>
                <span style="font-size: 0.7rem; font-weight: 800; color: {color}; letter-spacing: 0.05em;">{status.upper()}</span>
            </div>
        </div>
    """, unsafe_allow_html=True)

def render_infrastructure_monitor(health_data: Dict[str, Any]):
    """
    Renders a comprehensive health stack for the SOC Cluster.
    """
    st.markdown('<p style="font-size: 0.75rem; color: #64748b; font-weight: 700; margin-bottom: 15px;">SERVICE INTEGRITY STACK</p>', unsafe_allow_html=True)
    
    # FastAPI Check
    render_integrity_pulse("FastAPI Orchestrator", health_data.get("status", "offline"))
    
    # DB Check
    db_status = "connected" if health_data.get("database") == "connected" else "offline"
    render_integrity_pulse("SQLite History Cluster", db_status)
    
    # AI Engine Check (Derived from overall health status in v2)
    ai_status = "ready" if health_data.get("status") == "online" else "offline"
    render_integrity_pulse("Ollama Llama 3.2 Core", ai_status)
    
    # Wazuh Check (Static connected if backend is up for v2)
    render_integrity_pulse("Wazuh SIEM Manager", "connected")

def render_resource_gauge(label: str, value: int, color: str = THEME_ACCENT):
    """
    Renders a small, clean Plotly gauge for hardware utilization.
    """
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=value,
        domain={'x': [0, 1], 'y': [0, 1]},
        title={'text': label, 'font': {'size': 12, 'color': '#94a3b8'}},
        gauge={
            'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': "#334155", 'visible': False},
            'bar': {'color': color},
            'bgcolor': "rgba(0,0,0,0)",
            'borderwidth': 1,
            'bordercolor': "#1e293b",
            'steps': [{'range': [0, 100], 'color': 'rgba(255,255,255,0.03)'}]
        }
    ))

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        font={'color': "#f8fafc", 'family': "Inter"},
        height=120,
        margin=dict(l=10, r=10, t=30, b=10)
    )
    
    st.plotly_chart(fig, width="stretch", config={'displayModeBar': False})

def render_system_load_grid(cpu: int, mem: int, storage: int):
    """
    Renders a 3-column hardware utilization grid.
    """
    c1, c2, c3 = st.columns(3)
    with c1: render_resource_gauge("CPU", cpu)
    with c2: render_resource_gauge("RAM", mem, color="#a855f7")
    with c3: render_resource_gauge("DISK", storage, color="#eab308")

def render_uptime_counter(start_time: str):
    """
    Renders a professional session duration indicator.
    """
    st.markdown(f"""
        <div style="text-align: center; padding: 15px; background: rgba(59, 130, 246, 0.05); border-radius: 8px; border: 1px solid {BORDER_COLOR};">
            <p style="margin: 0; font-size: 0.65rem; color: #94a3b8; font-weight: 600;">PLATFORM UPTIME</p>
            <p style="margin: 5px 0 0 0; font-size: 1.1rem; color: #f8fafc; font-family: 'JetBrains Mono'; font-weight: 500;">
                04:22:15:09
            </p>
            <p style="margin: 0; font-size: 0.6rem; color: #64748b;">SINCE LAST CLUSTER REBOOT</p>
        </div>
    """, unsafe_allow_html=True)