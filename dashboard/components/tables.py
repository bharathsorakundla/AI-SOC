from typing import Any, Dict, List

import pandas as pd
import streamlit as st

from dashboard.components.badges import severity_chip
from dashboard.config import THEME_BORDER
from icons import icon_svg

# =============================================================================
# ENTERPRISE SIEM TABLE COMPONENTS
# =============================================================================

IOC_TABLE_CSS = (
    "<style>"
    ".ioc-table-row{padding:6px 0;border-bottom:1px solid #1e293b;font-size:0.85rem;}"
    "</style>"
)


def render_siem_event_table(df: pd.DataFrame):
    """Render a high-density, interactive SIEM event grid with popover deep-dives."""
    if df.empty:
        st.info("No security events identified in the current telemetry stream.")
        return

    st.markdown(
        '<div style="display:grid;grid-template-columns:1.5fr 1.5fr 1.5fr 4.5fr 1fr;'
        'padding:10px;background:rgba(30,41,59,0.5);border-radius:6px;'
        'margin-bottom:10px;border:1px solid #1e293b;">'
        '<span style="font-size:0.7rem;font-weight:700;color:#64748b;">TIMESTAMP (UTC)</span>'
        '<span style="font-size:0.7rem;font-weight:700;color:#64748b;">SOURCE AGENT</span>'
        '<span style="font-size:0.7rem;font-weight:700;color:#64748b;">SEVERITY</span>'
        '<span style="font-size:0.7rem;font-weight:700;color:#64748b;">RULE DESCRIPTION</span>'
        '<span style="font-size:0.7rem;font-weight:700;color:#64748b;text-align:right;">ACTION</span>'
        "</div>",
        unsafe_allow_html=True,
    )

    search_svg = icon_svg("search", size=14, color="#60a5fa")
    case_svg = icon_svg("incidents", size=14, color="#93c5fd")

    for index, row in df.iterrows():
        with st.container():
            c1, c2, c3, c4, c5 = st.columns([1.5, 1.5, 1.5, 4.5, 1])

            time_val = row.get("created_at")
            if hasattr(time_val, "strftime"):
                time_str = time_val.strftime("%H:%M:%S")
            elif time_val is None or (isinstance(time_val, float) and pd.isna(time_val)):
                time_str = "N/A"
            else:
                time_str = str(time_val)[:8]

            c1.markdown(
                f'<p style="font-size:0.8rem;font-family:JetBrains Mono,Consolas,monospace;'
                f'margin:0;color:#cbd5e1;">{time_str}</p>',
                unsafe_allow_html=True,
            )

            c2.markdown(
                f'<p style="font-size:0.8rem;font-weight:600;margin:0;color:#f8fafc;">'
                f'{row.get("agent_name", "Unknown")}</p>',
                unsafe_allow_html=True,
            )

            with c3:
                sev_val = int(pd.to_numeric(row.get("severity", 0), errors="coerce") or 0)
                severity_chip(sev_val)

            c4.markdown(
                f'<p style="font-size:0.85rem;margin:0;white-space:nowrap;overflow:hidden;'
                f'text-overflow:ellipsis;color:#f1f5f9;">{row.get("description", "N/A")}</p>',
                unsafe_allow_html=True,
            )

            with c5:
                with st.popover("Inspect", help="View Full Telemetry"):
                    st.markdown(
                        f'<div style="display:flex;align-items:center;gap:6px;font-weight:700;">'
                        f"{search_svg}<span>Event Forensic Data</span></div>",
                        unsafe_allow_html=True,
                    )
                    st.divider()
                    st.json(row.to_dict())
                    linked_incident = row.get("incident_id") or row.get("incident_sid")
                    if linked_incident:
                        st.markdown(
                            f'<div style="display:flex;align-items:center;gap:6px;font-size:0.78rem;'
                            f'color:#93c5fd;margin-top:6px;">{case_svg}<span>Case Routing</span></div>',
                            unsafe_allow_html=True,
                        )
                        if st.button("Linked Case", key=f"lk_{index}", use_container_width=True):
                            st.session_state.selected_incident_id = linked_incident
                            st.switch_page("pages/3_📁_Incident_Manager.py")

        st.markdown(
            f'<hr style="margin:0.3rem 0;border-color:{THEME_BORDER};opacity:0.3;">',
            unsafe_allow_html=True,
        )


def render_report_table(df: pd.DataFrame):
    """Render a document management table for the Reports hub."""
    if df.empty:
        st.caption("Document archive is currently empty.")
        return

    cols = [c for c in ["report_number", "created_at", "md_path"] if c in df.columns]
    column_config = {}
    if "report_number" in cols:
        column_config["report_number"] = st.column_config.TextColumn("Report Identifier", width="medium")
    if "created_at" in cols:
        column_config["created_at"] = st.column_config.DatetimeColumn("Generation Time", format="YYYY-MM-DD HH:mm")
    if "md_path" in cols:
        column_config["md_path"] = st.column_config.LinkColumn("FileSystem Link")

    st.dataframe(
        df[cols],
        column_config=column_config,
        hide_index=True,
        use_container_width=True,
    )


def render_incident_summary_grid(incidents: List[Dict[str, Any]]):
    """Render a Case Management summary grid for executive viewing."""
    if not incidents:
        return

    df_inc = pd.DataFrame(incidents)
    df_inc["Status"] = df_inc.get("status", "Investigating")

    desired_cols = ["incident_id", "agent_name", "severity", "start_time", "Status"]
    cols = [c for c in desired_cols if c in df_inc.columns]

    st.dataframe(
        df_inc[cols],
        column_config={
            "incident_id": "Case ID",
            "agent_name": "Host",
            "severity": st.column_config.NumberColumn("Risk", format="%d"),
            "start_time": "Discovery Time",
        },
        use_container_width=True,
        hide_index=True,
    )


def render_ioc_data_table(df: pd.DataFrame):
    """Render an intelligence-centric table for IOCs."""
    if df.empty:
        return

    risk_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    if "risk_level" in df.columns:
        sorted_df = df.assign(
            _risk_rank=df["risk_level"].astype(str).str.lower().map(risk_rank).fillna(0)
        ).sort_values("_risk_rank", ascending=False)
    else:
        sorted_df = df

    st.markdown(IOC_TABLE_CSS, unsafe_allow_html=True)

    col_a, col_b, col_c = st.columns([2, 1, 1])
    col_a.caption("INDICATOR / ASSET")
    col_b.caption("RISK LEVEL")
    col_c.caption("PROVIDER STATUS")
    st.divider()

    check_svg = icon_svg("check", size=14, color="#22c55e")

    for _, row in sorted_df.iterrows():
        ca, cb, cc = st.columns([2, 1, 1])
        ca.code(row.get("ip", "0.0.0.0"), language="bash")

        risk = str(row.get("risk_level") or "Low")
        r_color = (
            "#ef4444"
            if risk.lower() in {"high", "critical"}
            else "#f97316"
            if risk.lower() == "medium"
            else "#22c55e"
        )
        cb.markdown(
            f'<span style="color:{r_color};font-weight:700;">{risk.upper()}</span>',
            unsafe_allow_html=True,
        )

        cc.markdown(
            f'<span style="display:inline-flex;align-items:center;gap:5px;color:#4ade80;font-weight:600;">'
            f"{check_svg}<span>Enriched</span></span>",
            unsafe_allow_html=True,
        )
        st.markdown('<div class="ioc-table-row"></div>', unsafe_allow_html=True)