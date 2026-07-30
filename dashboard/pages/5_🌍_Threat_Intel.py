import streamlit as st
import pandas as pd
import plotly.express as px
from datetime import datetime
import logging
import utils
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
    loading_skeleton
)

# Logger Configuration
logger = logging.getLogger("SOC-ThreatIntel")

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(
    page_title="AI-SOC | Threat Intelligence",
    page_icon="🌍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Apply Global Design System
apply_enterprise_theme()

# Security Gatekeeper
check_auth()

# Sidebar Identity
render_user_profile()

# Initialize API Client
api = SOCAPI()

# =============================================================================
# DATA LOGIC: INTELLIGENCE AGGREGATION
# =============================================================================

@st.cache_data(ttl=60)
def load_threat_intel():
    """
    Retrieves and flattens IOC enrichment data from the SQLite cache.
    """
    try:
        iocs = api.get_iocs()
        if not iocs:
            return pd.DataFrame()
        
        flattened = []
        for item in iocs:
            # Safely handle nested JSON fields from the backend
            geo = item.get("geo_data") or {}
            vt = item.get("vt_data") or {}
            abuse = item.get("abuse_data") or {}
            
            flattened.append({
                "ip": item.get("ip", "Unknown"),
                "risk_level": item.get("risk_level", "Low"),
                "country": geo.get("country", "Unknown"),
                "city": geo.get("city", "Unknown"),
                "asn": geo.get("asn", "Unknown"),
                "isp": geo.get("isp", "Unknown"),
                "lat": geo.get("latitude"),
                "lon": geo.get("longitude"),
                "vt_malicious": vt.get("malicious", 0),
                "vt_reputation": vt.get("reputation", 0),
                "abuse_score": abuse.get("confidence_score", 0),
                "total_reports": abuse.get("total_reports", 0),
                "last_updated": item.get("last_updated", "N/A")
            })
        return pd.DataFrame(flattened)
    except Exception as e:
        logger.error(f"Failed to load CTI data: {e}")
        return pd.DataFrame()

# =============================================================================
# UI COMPONENTS: INTEL DASHBOARD
# =============================================================================

def render_intel_metrics(df: pd.DataFrame):
    """Renders the top KPI row for Intelligence metrics."""
    st.markdown('<p style="color: #3b82f6; font-weight: 600; margin-bottom: 0;">CYBER THREAT INTELLIGENCE / REPUTATION</p>', unsafe_allow_html=True)
    st.title("Threat Intelligence Portal")
    st.markdown("---")
    
    if df.empty: return

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.metric(label="Known Indicators",value=len(df))
    with m2:
        high_risk = len(df[df['risk_level'] == 'High'])
        st.metric("High Risk Assets", high_risk)
    with m3:
        regions = df['country'].nunique()
        st.metric("Global Regions", regions)
    with m4:
        avg_abuse = f"{int(df['abuse_score'].mean())}%" if not df.empty else "0%"
        st.metric("Avg Abuse Confidence", avg_abuse)

def render_threat_map(df: pd.DataFrame):
    """Visualizes geographic threat origins."""
    
    # Filter for valid coordinate data
    map_df = df.dropna(subset=['lat', 'lon'])
    
    if not map_df.empty:
        fig = px.scatter_geo(
            map_df, lat="lat", lon="lon",
            color="risk_level",
            hover_name="ip",
            size="abuse_score",
            projection="natural earth",
            color_discrete_map={"High": "#ef4444", "Medium": "#f97316", "Low": "#22c55e"},
            template="plotly_dark"
        )
        fig.update_layout(
            height=400, margin=dict(l=0, r=0, t=0, b=0),
            paper_bgcolor='rgba(0,0,0,0)',
            geo=dict(bgcolor='rgba(0,0,0,0)', showframe=False, showcoastlines=True, coastlinecolor="#334155")
        )
        st.plotly_chart(fig, width="stretch")
    else:
        render_empty_state("Geographic telemetry unavailable", "Coordinates will populate after backend GeoIP enrichment.")
    

# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():
    # 1. Fetch Intelligence Data
    df = load_threat_intel()
    
    # 2. Render Header Metrics
    render_intel_metrics(df)

    if df.empty:
        render_empty_state("Intelligence cache is empty", "Extract and enrich IOCs from live incidents to populate this portal.")
        return

    # =============================================================================
    # 3. Visualization Row
    # =============================================================================

    col_map, col_risk = st.columns([2, 1])

    with col_map:
        st.subheader("Global Threat Origin Distribution")
        render_threat_map(df)

    with col_risk:
        st.subheader("Risk Weighting")

        fig_pie = px.pie(
            df,
            names="risk_level",
            color="risk_level",
            color_discrete_map={
                "High": "#ef4444",
                "Medium": "#f97316",
                "Low": "#22c55e"
         },
            hole=0.6,
            template="plotly_dark"
     )

        fig_pie.update_layout(
            height=350,
            margin=dict(l=10, r=10, t=10, b=10),
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)"
     )

        st.plotly_chart(fig_pie, width="stretch")

    # 4. Interactive Indicator Explorer
    st.write("##")
    st.subheader("Indicator Intelligence Explorer")
    
    # Search and Filter Bar
    s_col1, s_col2 = st.columns([3, 1])
    query = s_col1.text_input("🔍 Search Indicators", placeholder="Search IP, ASN, or Country...")
    risk_filter = s_col2.multiselect("Risk Filter", options=["High", "Medium", "Low"], default=["High", "Medium", "Low"])

    # Execution of Filtering
    filtered_df = df[df['risk_level'].isin(risk_filter)]
    if query:
        mask = filtered_df.astype(str).apply(lambda x: x.str.contains(query, case=False)).any(axis=1)
        filtered_df = filtered_df[mask]

    # Grid Display
    if not filtered_df.empty:
        for _, row in filtered_df.iterrows():
            with st.container():
                c1, c2, c3, c4 = st.columns([2, 2, 2, 1.5])
                c1.markdown(f"**Asset:** `{row['ip']}`")
                c2.markdown(f"**Geo:** {row['country']} ({row['city']})")
                c3.markdown(f"**ASN:** {row['asn']}")
                
                # Risk Badge
                r_color = "#ef4444" if row['risk_level'] == "High" else "#f97316" if row['risk_level'] == "Medium" else "#22c55e"
                c4.markdown(f'<span class="status-pill" style="background:{r_color}22; color:{r_color}; border:1px solid {r_color}44;">{row["risk_level"]} RISK</span>', unsafe_allow_html=True)
                
                # Expandable Details
                with st.expander("Technical Reputation Breakdown"):
                    e1, e2, e3 = st.columns(3)
                    with e1:
                        render_risk_gauge(row["abuse_score"],"Abuse Confidence",key=f"abuse_{row['ip']}")    
                    with e2:
                        st.markdown('<div style="text-align:center; padding-top:20px;">', unsafe_allow_html=True)
                        st.metric("VirusTotal Hits", f"{row['vt_malicious']} Engines")
                        st.caption(f"Reputation Score: {row['vt_reputation']}")
                        st.markdown('</div>', unsafe_allow_html=True)
                    with e3:
                        st.markdown('<div style="text-align:center; padding-top:20px;">', unsafe_allow_html=True)
                        st.metric("Reports", row['total_reports'])
                        st.caption(f"Last Sync: {str(row['last_updated'])[:16]}")
                        st.markdown('</div>', unsafe_allow_html=True)
                
                st.markdown('<hr style="margin:0.5rem 0; border-color:#1e293b; opacity:0.4;">', unsafe_allow_html=True)
    else:
        st.info("No indicators match the selected criteria.")

if __name__ == "__main__":
    main()
    st.caption(
    f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec"
    )