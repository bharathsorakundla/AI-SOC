import streamlit as st
import pandas as pd
import plotly.express as px
import logging
import time

PAGE_START = time.perf_counter()
from config import PAGE_CONFIG, apply_enterprise_theme
# Absolute imports from the dashboard structure
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import (
    render_kpi_card,
    render_empty_state)

# Logger Configuration
logger = logging.getLogger("SOC-MITRE")

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(**PAGE_CONFIG)
apply_enterprise_theme()
check_auth()
render_user_profile()

api = SOCAPI()

# =============================================================================
# DATA LOGIC: MITRE CONTEXT AGGREGATION
# =============================================================================

@st.cache_data(ttl=60)
def load_mitre_context():
    """
    Retrieves alert telemetry and extracts flattened MITRE ATT&CK mappings.
    """
    try:
        alerts = api.get_alerts(limit=1000)
        if not alerts:
            return pd.DataFrame()

        mitre_rows = []
        for a in alerts:

            ids = a.get("mitre_ids") or []
            techniques = a.get("mitre_techniques") or []
            tactics = a.get("mitre_tactics") or []

            tag_count = max(
                len(ids),
                len(techniques),
                len(tactics)
            )

            for i in range(tag_count):
                mitre_rows.append({
                "mitre_id": ids[i] if i < len(ids) else "N/A",
                "technique": techniques[i] if i < len(techniques) else "Unknown",
                "tactic": tactics[i] if i < len(tactics) else "Unknown",
                "severity": a.get("severity", 0),
                "created_at": a.get("created_at"),
                "agent": a.get("agent_name", "Unknown"),
            })
                
        return pd.DataFrame(mitre_rows)
    except Exception as e:
        logger.error(f"Failed to aggregate MITRE telemetry: {e}")
        return pd.DataFrame()

# =============================================================================
# UI COMPONENTS: MITRE ANALYTICS
# =============================================================================

def render_mitre_metrics(df: pd.DataFrame):
    """Renders the framework-level KPI summary."""
    st.markdown('<p style="color: #3b82f6; font-weight: 600; margin-bottom: 0;">ADVERSARY TTPs / FRAMEWORK COVERAGE</p>', unsafe_allow_html=True)
    st.title("MITRE Command Center")
    st.markdown("---")

    if df.empty: return

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        render_kpi_card("Observed Techniques", df['mitre_id'].nunique(), icon="🎯")
    with m2:
        top_tactic = df['tactic'].mode()[0] if not df.empty else "N/A"
        render_kpi_card("Primary Tactic", top_tactic, icon="⚔️")
    with m3:
        crit_mitre = len(df[df['severity'] >= 13])
        render_kpi_card("Critical Techniques", crit_mitre, delta="High Impact TTPs", icon="💀", is_critical=(crit_mitre > 0))
    with m4:
        render_kpi_card("Matrix Version", "14.1 Enterprise", icon="📊")

def render_killchain_timeline(df: pd.DataFrame):
    """Visualizes the progression of tactics over time."""
    st.subheader("Tactical Kill-Chain Progression")
    
    if not df.empty:
        df['created_at'] = pd.to_datetime(df['created_at'])
        timeline_df = df.sort_values('created_at')
        
        fig = px.scatter(
            timeline_df, x="created_at", y="tactic", 
            color="severity", size="severity",
            hover_name="technique",
            color_continuous_scale="Reds",
            template="plotly_dark"
        )
        fig.update_layout(
            height=320, margin=dict(l=0, r=0, t=10, b=0),
            paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)',
            xaxis_title=None, yaxis_title=None,
            yaxis={'categoryorder':'total ascending'}
        )
        st.plotly_chart(fig, width="stretch", config={'displayModeBar': False})
    else:
        render_empty_state("No TTP timeline data available")
    st.markdown('</div>', unsafe_allow_html=True)

# =============================================================================
# MAIN INTERFACE
# =============================================================================

def main():
    # 1. Fetch MITRE Data
    df = load_mitre_context()
    
    # 2. Render Header
    render_mitre_metrics(df)

    if df.empty:
        render_empty_state("No MITRE techniques mapped", "Ensure Wazuh rules contain valid MITRE ID tags to populate this matrix.")
        return

    # 3. Kill-Chain Progression Visual
    render_killchain_timeline(df)

    # 4. Tactical Treemap Heatmap
    st.write("##")
    col_heat, col_list = st.columns([2, 1])
    
    with col_heat:
        
        st.subheader("Technique Exposure Heatmap")
        
        # Aggregate observations for Treemap
        heat_df = df.groupby(['tactic', 'technique', 'mitre_id']).size().reset_index(name='count')
        
        fig_heat = px.treemap(
            heat_df, path=[px.Constant("Matrix"), 'tactic', 'technique'], 
            values='count',
            color='count', color_continuous_scale="Blues",
            template="plotly_dark"
        )
        fig_heat.update_layout(margin=dict(t=30, l=5, r=5, b=5), height=400, paper_bgcolor='rgba(0,0,0,0)')
        st.plotly_chart(fig_heat, width="stretch")
        st.markdown('</div>', unsafe_allow_html=True)

    with col_list:
        st.subheader("Technique Intelligence")
        
        # Distinct Techniques with Max Severity
        tech_summary = (
            df.groupby('mitre_id')
            .agg({'technique': 'first', 'tactic': 'first', 'severity': 'max'})
            .reset_index()
            .sort_values('severity', ascending=False)
        )
        
        # Search for TTPs
        q = st.text_input("🔍 Filter Techniques", placeholder="ID or name...")
        if q:
            tech_summary = tech_summary[
                tech_summary['technique'].str.contains(q, case=False) | 
                tech_summary['mitre_id'].str.contains(q, case=False)
            ]

        for _, row in tech_summary.iterrows():
            with st.container():
                st.markdown(f"""
                    <div class="soc-card" style="padding: 10px; margin-bottom: 8px;">
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <span style="font-weight: 700; color: #f8fafc; font-size: 0.85rem;">{row['technique']}</span>
                            <span style="font-size: 0.7rem; color: #3b82f6; font-family: JetBrains Mono;">{row['mitre_id']}</span>
                        </div>
                        <p style="margin: 4px 0; font-size: 0.75rem; color: #94a3b8;">{row['tactic'].upper()}</p>
                    </div>
                """, unsafe_allow_html=True)

# 5. Full Matrix Drill-down
    st.write("---")
    st.subheader("Framework Context Explorer")


    def severity_text(level):
        """
        Convert numeric severity into a readable label.
        """
        if level >= 15:
            return "CRITICAL"
        elif level >= 12:
            return "HIGH"
        elif level >= 8:
            return "MEDIUM"
        return "LOW"


    # Filter matrix by Tactic
    all_tactics = sorted(df["tactic"].dropna().unique().tolist())

    if not all_tactics:
        st.info("No MITRE tactics available.")
        return

    selected_tactic = st.selectbox(
        "🎯 Target Tactic for Deep Dive",
        options=all_tactics,
    )

    if selected_tactic:

        tactic_df = df[df["tactic"] == selected_tactic].copy()

        tactic_df["severity"] = tactic_df["severity"].apply(severity_text)

        tactic_df["created_at"] = pd.to_datetime(
            tactic_df["created_at"]
        )
        tactic_df = tactic_df.sort_values(
        "created_at",
        ascending=False,
    )

        tactic_df["created_at"] = tactic_df["created_at"].dt.strftime(
            "%Y-%m-%d %H:%M:%S"
    )

        st.dataframe(
            tactic_df[
            [
            "created_at",
            "agent",
            "technique",
            "mitre_id",
            "severity",
        ]
    ],
    width="stretch",
    hide_index=True,
)


if __name__ == "__main__":
    main()
    st.caption(
    f"Page render time: {time.perf_counter() - PAGE_START:.2f} sec"
    )