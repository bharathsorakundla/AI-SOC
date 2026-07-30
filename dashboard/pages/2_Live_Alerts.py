import streamlit as st
import pandas as pd
import re
from datetime import datetime
import time

PAGE_START = time.perf_counter()
# Absolute imports
from config import PAGE_CONFIG, apply_enterprise_theme
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import (
    severity_chip, 
    render_empty_state,
    render_mitre_widget
)

# =============================================================================
# SCHEMA COMPATIBILITY & NORMALIZATION
# =============================================================================

def normalize_telemetry(df: pd.DataFrame) -> pd.DataFrame:
    """
    Standardizes diverse backend JSON structures into a unified SIEM model.
    Handles aliases for Agents, Severity, Timestamps, and Descriptions.
    """
    if df.empty:
        return df

    # Map backend variance to internal standard
    mappings = {
        "agent_name": ["agent_name", "agent", "hostname", "computer_name", "endpoint", "agent.name"],
        "severity": ["severity", "level", "rule.level", "rule_level"],
        "created_at": ["created_at", "timestamp", "time", "event_time", "@timestamp"],
        "description": ["description", "rule.description", "msg", "message", "full_log"],
        "rule_id": ["rule_id", "rule.id", "rule_id_code"],
        "wazuh_id": ["wazuh_id", "id", "_id", "alert_id"],
        "incident_id": ["incident_id", "case_id", "inc_id"]
    }

    normalized_df = df.copy()

    for target, sources in mappings.items():
        # Find the first matching field from the backend
        existing_source = next((s for s in sources if s in normalized_df.columns), None)
        
        if existing_source:
            normalized_df[target] = normalized_df[existing_source]
        else:
            # Default values to prevent logic breaks
            if target == "severity": normalized_df[target] = 0
            elif target == "created_at": normalized_df[target] = datetime.now()
            elif target == "description": normalized_df[target] = "No description available"
            else: normalized_df[target] = "Unknown Endpoint"

    # Enforce data types
    try:
        normalized_df['created_at'] = pd.to_datetime(normalized_df['created_at'])
    except:
        normalized_df['created_at'] = datetime.now()
        
    normalized_df['severity'] = pd.to_numeric(normalized_df['severity'], errors='coerce').fillna(0).astype(int)
    
    return normalized_df

# =============================================================================
# PAGE CONFIGURATION & STATE
# =============================================================================
st.set_page_config(**PAGE_CONFIG)
apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "alerts"
render_user_profile()

api = SOCAPI()

# State for Pagination and AI caching
if "page_number" not in st.session_state:
    st.session_state.page_number = 0
if "ai_analysis_cache" not in st.session_state:
    st.session_state.ai_analysis_cache = {}

# =============================================================================
# SIEM FILTER LOGIC
# =============================================================================

def apply_siem_filters(df: pd.DataFrame):
    with st.sidebar:
        st.divider()
        st.header("🔍 SIEM Filters")
        
        search_query = st.text_input("Search Logs", placeholder="IP, User, or Description...")
        
        severity_range = st.select_slider(
            "Min Severity",
            options=[0, 3, 5, 7, 10, 12, 13, 15],
            value=0
        )
        
        agents = ["All Agents"]
        if not df.empty and "agent_name" in df.columns:
            unique_agents = [str(a) for a in df['agent_name'].unique().tolist() if a]
            agents.extend(sorted(unique_agents))
            
        selected_agent = st.selectbox("Endpoint Filter", options=agents)

    filtered_df = df.copy()
    if not filtered_df.empty:
        filtered_df = filtered_df[filtered_df['severity'] >= severity_range]
        if selected_agent != "All Agents":
            filtered_df = filtered_df[filtered_df['agent_name'].astype(str) == selected_agent]
        if search_query:
            mask = (
                filtered_df["description"].astype(str).str.contains(
                    search_query,
                    case=False,
                    na=False
                )
            ).any(axis=1)
            filtered_df = filtered_df[mask]
    return filtered_df

# =============================================================================
# UI COMPONENT: INVESTIGATION BLADE
# =============================================================================

def render_investigation_blade(alert: pd.Series, index: int):
    t_ai, t_intel, t_mitre, t_raw = st.tabs([
        "🧠 AI FORENSICS", "🌐 THREAT INTEL", "🎯 MITRE ATT&CK", "🛠️ RAW DATA"
    ])
    
    alert_id = str(alert.get('wazuh_id', index))
    incident_id = str(
        alert.get("incident_sid")
        or alert.get("incident_id")
        or "N/A"
    )

    with t_ai:
        if alert_id in st.session_state.ai_analysis_cache:
            st.markdown(st.session_state.ai_analysis_cache[alert_id])
        else:
            if st.button("🤖 GENERATE TECHNICAL ASSESSMENT", key=f"ai_btn_{alert_id}_{index}", width="stretch"):
                with st.status("Analyzing forensic evidence...", expanded=True) as status:
                    st.write("Querying SQLite for incident context...")
                    question = f"Analyze this alert technical evidence and provide root cause: {alert.get('description')}"
                    
                    # Call POST /api/v1/analysis/chat
                    response = api.chat_with_ai(incident_id=incident_id, question=question, history=[])
                    
                    if response:
                        st.session_state.ai_analysis_cache[alert_id] = response
                        status.update(label="Analysis Complete", state="complete")
                        st.rerun()
                    else:
                        status.update(label="Ollama Offline", state="error")
                        st.error("The AI core did not respond. Verify Ollama is running.")

    with t_intel:
        with st.spinner("Correlating with Intel Cache..."):
            all_iocs = api.get_ioc()
            # Simple IP discovery in the log
            found_ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", str(alert.to_dict()))
            matches = [i for i in all_iocs if i.get('ip') in found_ips]

        if matches:
            for ioc in matches:
                st.markdown(f"#### Indicator: `{ioc['ip']}`")
                c1, c2, c3 = st.columns(3)
                c1.metric("Risk Level", ioc.get('risk_level', 'Unknown'))
                c2.metric("VT Detections", ioc.get('vt_data', {}).get('malicious', 0))
                c3.metric("Abuse Score", f"{ioc.get('abuse_data', {}).get('confidence_score', 0)}%")
        else:
            st.info("No intelligence enrichment available for this event.")

    with t_mitre:
        mitre_ids = alert.get("mitre_ids")
        if isinstance(mitre_ids, list) and mitre_ids:
            render_mitre_widget(mitre_ids)
        else:
            st.warning("No TTPs mapped to this detection rule.")

    with t_raw:
        st.json(alert.to_dict())

# =============================================================================
# MAIN SIEM INTERFACE
# =============================================================================

def main():
    # 1. Header
    col_h1, col_h2 = st.columns([4, 1])
    with col_h1:
        st.markdown('<p style="color: #3b82f6; font-weight: 600; margin-bottom: 0;">SIEM / REAL-TIME MONITORING</p>', unsafe_allow_html=True)
        st.title("SIEM Live Alerts")
    
    # 2. Data Acquisition
    with st.spinner("Streaming Telemetry from API..."):
        raw_data = api.get_alerts(limit=1000)
        
    
    df_raw = pd.DataFrame(raw_data) if raw_data else pd.DataFrame()
    df_norm = normalize_telemetry(df_raw)
    
    # 3. Apply Filtering
    df_filtered = apply_siem_filters(df_norm)

    # 4. Export logic
    with col_h2:
        st.write("##")
        if not df_filtered.empty:
            csv = df_filtered.to_csv(index=False).encode('utf-8')
            st.download_button("📦 EXPORT CSV", data=csv, file_name="alerts_export.csv", mime="text/csv", width="stretch")

    # 5. Empty State
    if df_filtered.empty:
        render_empty_state(
            "Event Stream is Silent",
            "Awaiting telemetry from Wazuh or active filters are too restrictive."
        )
        return

    #6. Pagination Logic
    page_size = st.sidebar.selectbox(
        "Rows per page",
        [25, 50, 100, 250],
        index=2,
        key="page_size"
    )
    if "previous_page_size" not in st.session_state:
        st.session_state.previous_page_size = page_size
    if page_size != st.session_state.previous_page_size:
        st.session_state.page_number = 0
        st.session_state.previous_page_size = page_size


    limit = page_size
    
    total_pages = (
        len(df_filtered) // limit
        + (1 if len(df_filtered) % limit else 0)

    )
    if st.session_state.page_number >= total_pages:
        st.session_state.page_number = max(total_pages - 1, 0)

    start_idx = st.session_state.page_number * limit
    end_idx = start_idx + limit

    df_paged = df_filtered.iloc[start_idx:end_idx]

    # 7. Rendering the SIEM Table
    st.write("##")
    h_col1, h_col2, h_col3, h_col4 = st.columns([1.5, 1.5, 1.5, 5])
    h_col1.markdown("<p style='font-size:0.75rem; font-weight:700; color:#64748b;'>TIMESTAMP</p>", unsafe_allow_html=True)
    h_col2.markdown("<p style='font-size:0.75rem; font-weight:700; color:#64748b;'>AGENT</p>", unsafe_allow_html=True)
    h_col3.markdown("<p style='font-size:0.75rem; font-weight:700; color:#64748b;'>SEVERITY</p>", unsafe_allow_html=True)
    h_col4.markdown("<p style='font-size:0.75rem; font-weight:700; color:#64748b;'>DESCRIPTION</p>", unsafe_allow_html=True)
    st.markdown('<hr style="margin:0.5rem 0; border-color:#334155;">', unsafe_allow_html=True)

    for index, row in df_paged.iterrows():
        with st.container():
            c1, c2, c3, c4 = st.columns([1.5, 1.5, 1.5, 5])
            
            time_str = (row["created_at"].strftime("%d-%b-%Y %H:%M:%S")if hasattr(row["created_at"], "strftime")else "Unknown")
            c1.markdown(f"<p style='font-size:0.85rem; font-family:JetBrains Mono;'>{time_str}</p>", unsafe_allow_html=True)
            c2.markdown(f"<p style='font-size:0.85rem;'><b>{row['agent_name']}</b></p>", unsafe_allow_html=True)
            with c3: severity_chip(row['severity'])
            
            with c4:
                with st.expander(str(row['description'])):
                    render_investigation_blade(row, index)
        
        st.markdown('<hr style="margin:0.2rem 0; border-color:#1e293b; opacity:0.4;">', unsafe_allow_html=True)

    # 8. Navigation
    st.write("##")
    p1, p2, p3 = st.columns([2, 2, 2])
    with p1:
        if st.button("⬅️ PREV", width="stretch", disabled=st.session_state.page_number == 0):
            st.session_state.page_number -= 1
            st.rerun()
    with p2:
        st.markdown(f"<p style='text-align:center; padding-top:10px;'>Page {st.session_state.page_number + 1} of {total_pages}</p>", unsafe_allow_html=True)
    with p3:
        if st.button("NEXT ➡️", width="stretch", disabled=st.session_state.page_number >= total_pages - 1):
            st.session_state.page_number += 1
            st.rerun()

if __name__ == "__main__":
    main()
    st.caption(
    f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec"
    )