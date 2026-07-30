import streamlit as st
import pandas as pd
from typing import List, Dict, Any, Optional
from dashboard.config import THEME_BORDER, THEME_ACCENT
from dashboard.components.badges import severity_chip, incident_status_badge

# =============================================================================
# ENTERPRISE SIEM TABLE COMPONENTS
# =============================================================================

def render_siem_event_table(df: pd.DataFrame):
    """
    Renders a high-density, interactive SIEM event grid with popover deep-dives.
    """
    if df.empty:
        st.info("No security events identified in the current telemetry stream.")
        return

    # 1. SIEM Header Row
    st.markdown("""
        <div style="display: grid; grid-template-columns: 1.5fr 1.5fr 1.5fr 4.5fr 1fr; padding: 10px; background: rgba(30, 41, 59, 0.5); border-radius: 5px; margin-bottom: 10px; border: 1px solid #1e293b;">
            <span style="font-size: 0.7rem; font-weight: 700; color: #64748b;">TIMESTAMP (UTC)</span>
            <span style="font-size: 0.7rem; font-weight: 700; color: #64748b;">SOURCE AGENT</span>
            <span style="font-size: 0.7rem; font-weight: 700; color: #64748b;">SEVERITY</span>
            <span style="font-size: 0.7rem; font-weight: 700; color: #64748b;">RULE DESCRIPTION</span>
            <span style="font-size: 0.7rem; font-weight: 700; color: #64748b; text-align: right;">ACTION</span>
        </div>
    """, unsafe_allow_html=True)

    # 2. Iterate and render rows using specialized layout
    for index, row in df.iterrows():
        with st.container():
            c1, c2, c3, c4, c5 = st.columns([1.5, 1.5, 1.5, 4.5, 1])
            
            # Timestamp with Mono Font
            time_val = row.get('created_at')
            time_str = time_val.strftime('%H:%M:%S') if hasattr(time_val, 'strftime') else str(time_val)[:8]
            c1.markdown(f"<p style='font-size: 0.8rem; font-family: \"JetBrains Mono\"; margin:0; color: #cbd5e1;'>{time_str}</p>", unsafe_allow_html=True)
            
            # Agent Badge
            c2.markdown(f"<p style='font-size: 0.8rem; font-weight: 600; margin:0; color: #f8fafc;'>{row.get('agent_name', 'Unknown')}</p>", unsafe_allow_html=True)
            
            # Severity Badge
            with c3:
                severity_chip(int(row.get('severity', 0)))
            
            # Description
            c4.markdown(f"<p style='font-size: 0.85rem; margin:0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: #f1f5f9;'>{row.get('description', 'N/A')}</p>", unsafe_allow_html=True)
            
            # Action / Popover for Metadata
            with c5:
                with st.popover("🔎", help="View Full Telemetry"):
                    st.markdown("#### Event Forensic Data")
                    st.divider()
                    st.json(row.to_dict())
                    if st.button("📁 Linked Case", key=f"lk_{index}", width="stretch"):
                        st.session_state.selected_incident_id = row.get('incident_id')
                        st.switch_page("pages/3_📁_Incident_Manager.py")

        st.markdown(f'<hr style="margin: 0.3rem 0; border-color: {THEME_BORDER}; opacity: 0.3;">', unsafe_allow_html=True)

def render_report_table(df: pd.DataFrame):
    """
    Renders a professional document management table for the Reports hub.
    """
    if df.empty:
        st.caption("Document archive is currently empty.")
        return

    st.dataframe(
        df[['report_number', 'created_at', 'md_path']],
        column_config={
            "report_number": st.column_config.TextColumn("Report Identifier", width="medium"),
            "created_at": st.column_config.DatetimeColumn("Generation Time", format="YYYY-MM-DD HH:mm"),
            "md_path": st.column_config.LinkColumn("FileSystem Link")
        },
        hide_index=True,
        width="stretch"
    )

def render_incident_summary_grid(incidents: List[Dict[str, Any]]):
    """
    Renders a Case Management summary grid for executive viewing.
    """
    if not incidents:
        return
        
    df_inc = pd.DataFrame(incidents)
    
    # Process display columns
    df_inc['Status'] = "Investigating" # Default state for V2 logic
    
    st.dataframe(
        df_inc[['incident_id', 'agent_name', 'severity', 'start_time', 'Status']],
        column_config={
            "incident_id": "Case ID",
            "agent_name": "Host",
            "severity": st.column_config.NumberColumn("Risk", format="%d ⚠️"),
            "start_time": "Discovery Time"
        },
        use_container_width=True,
        hide_index=True
    )

def render_ioc_data_table(df: pd.DataFrame):
    """
    Renders an intelligence-centric table for IOCs.
    """
    if df.empty:
        return

    # Visual sorting logic
    df = df.sort_values('risk_level', ascending=False)
    
    st.markdown("""
        <style>
        .ioc-table-row {
            padding: 8px;
            border-bottom: 1px solid #1e293b;
            font-size: 0.85rem;
        }
        </style>
    """, unsafe_allow_html=True)
    
    col_a, col_b, col_c = st.columns([2, 1, 1])
    col_a.caption("INDICATOR / ASSET")
    col_b.caption("RISK LEVEL")
    col_c.caption("PROVIDER STATUS")
    st.divider()

    for _, row in df.iterrows():
        ca, cb, cc = st.columns([2, 1, 1])
        ca.code(row.get('ip', '0.0.0.0'), language="bash")
        
        # Risk Text color
        risk = row.get('risk_level', 'Low')
        r_color = "#ef4444" if risk == "High" else "#f97316" if risk == "Medium" else "#22c55e"
        cb.markdown(f'<span style="color: {r_color}; font-weight: 700;">{risk.upper()}</span>', unsafe_allow_html=True)
        
        cc.markdown('✅ Enriched', unsafe_allow_html=True)
        st.markdown('<div class="ioc-table-row"></div>', unsafe_allow_html=True)