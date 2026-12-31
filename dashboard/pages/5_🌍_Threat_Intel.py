import ipaddress
import logging

import pandas as pd
import plotly.express as px
import streamlit as st

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import FAVICON_DATA_URI, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav
from utils import render_empty_state, render_risk_gauge

logger = logging.getLogger("SOC-ThreatIntel")

st.set_page_config(
    page_title="AI-SOC | Threat Intelligence",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "intel"

render_sidebar_nav("intel")
render_user_profile()

api = SOCAPI()

INTEL_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:3.2rem 2.0rem 1.35rem 2.0rem!important;}"
    "section[data-testid='stMain'] h1{"
    "margin:0!important;font-size:2.1rem!important;font-weight:750!important;"
    "letter-spacing:-0.02em!important;color:#f8fafc!important;line-height:1.15!important;}"
    ".intel-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.35rem 0;line-height:1.3;}"
    ".intel-title-row{display:flex;align-items:center;gap:0.7rem;margin:0 0 0.35rem 0;}"
    ".intel-subtitle{color:#94a3b8;font-size:0.9rem;margin:0 0 0.9rem 0;line-height:1.45;}"
    ".intel-subhead{display:flex;align-items:center;gap:0.45rem;font-size:1.0rem;"
    "font-weight:700;color:#f8fafc;margin-bottom:0.65rem;}"
    ".intel-label{display:inline-flex;align-items:center;gap:0.35rem;font-size:0.76rem;"
    "font-weight:600;color:#cbd5e1;margin-bottom:0.25rem;}"
    ".kpi-card{background:linear-gradient(180deg,rgba(15,23,42,0.96),rgba(10,16,29,0.98));"
    "border:1px solid #1e293b;border-radius:10px;padding:0.85rem 1.05rem;min-height:82px;"
    "display:flex;flex-direction:column;justify-content:space-between;}"
    ".kpi-label{font-size:0.72rem;color:#94a3b8;font-weight:600;}"
    ".kpi-value{font-size:1.65rem;font-weight:750;color:#f8fafc;line-height:1.1;margin-top:0.2rem;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:0.95rem 1.1rem!important;}"
    ".status-pill{display:inline-flex;align-items:center;padding:0.24rem 0.65rem;"
    "border-radius:999px;font-size:0.72rem;font-weight:700;letter-spacing:0.04em;white-space:nowrap;}"
    ".ioc-meta{color:#cbd5e1;font-size:0.85rem;}"
    "</style>"
)
st.markdown(INTEL_CSS, unsafe_allow_html=True)


def is_valid_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(value).strip())
        return addr.version == 4
    except ValueError:
        return False


@st.cache_data(ttl=60, show_spinner=False)
def load_threat_intel():
    """Retrieve and flatten IOC enrichment data from the SQLite cache."""
    try:
        iocs = api.get_iocs()
        if not iocs:
            return pd.DataFrame()

        flattened = []
        for item in iocs:
            ip = str(item.get("ip", "")).strip()
            if not is_valid_ipv4(ip):
                continue

            geo = item.get("geo_data") or {}
            vt = item.get("vt_data") or {}
            abuse = item.get("abuse_data") or {}

            addr = ipaddress.ip_address(ip)
            scope = "Private/Loopback" if (addr.is_private or addr.is_loopback) else "Public"

            flattened.append(
                {
                    "ip": ip,
                    "scope": scope,
                    "risk_level": item.get("risk_level", "Low"),
                    "country": geo.get("country", "Unknown"),
                    "city": geo.get("city", "Unknown"),
                    "asn": geo.get("asn", "Unknown"),
                    "isp": geo.get("isp", "Unknown"),
                    "lat": geo.get("latitude"),
                    "lon": geo.get("longitude"),
                    "vt_malicious": pd.to_numeric(vt.get("malicious", 0), errors="coerce") or 0,
                    "vt_reputation": pd.to_numeric(vt.get("reputation", 0), errors="coerce") or 0,
                    "abuse_score": pd.to_numeric(abuse.get("confidence_score", 0), errors="coerce") or 0,
                    "total_reports": pd.to_numeric(abuse.get("total_reports", 0), errors="coerce") or 0,
                    "last_updated": item.get("last_updated", "N/A"),
                }
            )
        return pd.DataFrame(flattened)
    except Exception as e:
        logger.error(f"Failed to load CTI data: {e}")
        return pd.DataFrame()


def _kpi_card(label: str, value: str):
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">{label}</div>'
        f'<div class="kpi-value">{value}</div></div>',
        unsafe_allow_html=True,
    )


def render_intel_header(df: pd.DataFrame):
    st.markdown(
        '<div class="intel-kicker">CYBER THREAT INTELLIGENCE / REPUTATION</div>',
        unsafe_allow_html=True,
    )
    title_svg = icon_svg("intel", size=26, color="#60A5FA")
    st.markdown(
        f'<div class="intel-title-row">{title_svg}<h1>Threat Intelligence Portal</h1></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="intel-subtitle">Cached indicator reputation, geographic origin, and enrichment telemetry.</div>',
        unsafe_allow_html=True,
    )

    if df.empty:
        return

    m1, m2, m3, m4 = st.columns(4, gap="medium")
    with m1:
        _kpi_card("Known Indicators", str(len(df)))
    with m2:
        _kpi_card("High Risk Assets", str(int((df["risk_level"] == "High").sum())))
    with m3:
        _kpi_card("Global Regions", str(int(df["country"].nunique())))
    with m4:
        _kpi_card("Avg Abuse Confidence", f"{int(df['abuse_score'].mean())}%")


def render_threat_map(df: pd.DataFrame):
    map_df = df.dropna(subset=["lat", "lon"])

    if not map_df.empty:
        fig = px.scatter_geo(
            map_df,
            lat="lat",
            lon="lon",
            color="risk_level",
            hover_name="ip",
            size="abuse_score",
            projection="natural earth",
            color_discrete_map={"High": "#ef4444", "Medium": "#f97316", "Low": "#22c55e"},
            template="plotly_dark",
        )
        fig.update_layout(
            height=380,
            margin=dict(l=0, r=0, t=0, b=0),
            paper_bgcolor="rgba(0,0,0,0)",
            geo=dict(
                bgcolor="rgba(0,0,0,0)",
                showframe=False,
                showcoastlines=True,
                coastlinecolor="#334155",
            ),
        )
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
    else:
        render_empty_state(
            "Geographic telemetry unavailable",
            "Coordinates will populate after backend GeoIP enrichment.",
        )


def main():
    df = load_threat_intel()
    render_intel_header(df)

    if df.empty:
        render_empty_state(
            "Intelligence cache is empty",
            "Extract and enrich IOCs from live incidents to populate this portal.",
        )
        return

    st.write("")
    col_map, col_risk = st.columns([2.1, 1], gap="medium")

    with col_map:
        with st.container(border=True):
            map_svg = icon_svg("intel", size=16, color="#60A5FA")
            st.markdown(
                f'<div class="intel-subhead">{map_svg}<span>Global Threat Origin Distribution</span></div>',
                unsafe_allow_html=True,
            )
            render_threat_map(df)

    with col_risk:
        with st.container(border=True):
            risk_svg = icon_svg("shield", size=16, color="#60A5FA")
            st.markdown(
                f'<div class="intel-subhead">{risk_svg}<span>Risk Weighting</span></div>',
                unsafe_allow_html=True,
            )
            fig_pie = px.pie(
                df,
                names="risk_level",
                color="risk_level",
                color_discrete_map={"High": "#ef4444", "Medium": "#f97316", "Low": "#22c55e"},
                hole=0.62,
                template="plotly_dark",
            )
            fig_pie.update_layout(
                height=340,
                margin=dict(l=8, r=8, t=8, b=8),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                legend=dict(orientation="h", yanchor="bottom", y=-0.12, xanchor="center", x=0.5),
            )
            st.plotly_chart(fig_pie, use_container_width=True, config={"displayModeBar": False})

    st.write("")
    with st.container(border=True):
        exp_svg = icon_svg("search", size=17, color="#60A5FA")
        st.markdown(
            f'<div class="intel-subhead">{exp_svg}<span>Indicator Intelligence Explorer</span></div>',
            unsafe_allow_html=True,
        )

        f1, f2, f3, f4 = st.columns([2.8, 1.6, 1.2, 0.9], gap="small", vertical_alignment="bottom")
        with f1:
            query = st.text_input(
                "Search Indicators",
                placeholder="Search IP, ASN, or Country...",
            )
        with f2:
            risk_filter = st.multiselect(
                "Risk Filter",
                options=["High", "Medium", "Low"],
                default=["High", "Medium", "Low"],
            )
        with f3:
            scope_filter = st.selectbox("Scope", options=["All", "Public", "Private/Loopback"], index=0)
        with f4:
            page_size = st.selectbox("Rows", [15, 25, 50, 100], index=0)

        hide_zero_noise = st.checkbox("Hide zero-hit / zero-report low-risk indicators", value=False)

        filtered_df = df[df["risk_level"].isin(risk_filter)]
        if scope_filter != "All":
            filtered_df = filtered_df[filtered_df["scope"] == scope_filter]

        if query:
            mask = (
                filtered_df.astype(str)
                .apply(lambda x: x.str.contains(query, case=False, na=False, regex=False))
                .any(axis=1)
            )
            filtered_df = filtered_df[mask]

        if hide_zero_noise:
            filtered_df = filtered_df[
                (filtered_df["risk_level"] != "Low")
                | (filtered_df["abuse_score"] > 0)
                | (filtered_df["vt_malicious"] > 0)
                | (filtered_df["total_reports"] > 0)
            ]

        if filtered_df.empty:
            st.info("No indicators match the selected criteria.")
            return

        total_pages = max(1, (len(filtered_df) + page_size - 1) // page_size)
        p_col1, p_col2, p_col3 = st.columns([2.6, 1.0, 1.4], gap="small", vertical_alignment="center")
        with p_col1:
            st.caption(f"Showing {len(filtered_df)} matching indicator(s)")
        with p_col2:
            page = st.number_input("Page", min_value=1, max_value=total_pages, value=1, step=1, label_visibility="collapsed")
        with p_col3:
            st.caption(f"Page {page} of {total_pages}")

        page_df = filtered_df.iloc[(page - 1) * page_size : page * page_size]

        for idx, (_, row) in enumerate(page_df.iterrows()):
            with st.container(border=True):
                c1, c2, c3, c4 = st.columns([2.0, 2.2, 1.8, 1.2], gap="medium", vertical_alignment="center")
                c1.markdown(f'<span class="ioc-meta"><b>Asset:</b> <code>{row["ip"]}</code></span>', unsafe_allow_html=True)
                c2.markdown(f'<span class="ioc-meta"><b>Geo:</b> {row["country"]} ({row["city"]})</span>', unsafe_allow_html=True)
                c3.markdown(f'<span class="ioc-meta"><b>ASN:</b> {row["asn"]}</span>', unsafe_allow_html=True)

                r_color = (
                    "#ef4444"
                    if row["risk_level"] == "High"
                    else "#f97316"
                    if row["risk_level"] == "Medium"
                    else "#22c55e"
                )
                c4.markdown(
                    f'<div style="text-align:right;"><span class="status-pill" style="background:{r_color}22; '
                    f'color:{r_color};border:1px solid {r_color}44;">{row["risk_level"]} RISK</span></div>',
                    unsafe_allow_html=True,
                )

                with st.expander("Technical Reputation Breakdown"):
                    e1, e2, e3 = st.columns(3)
                    with e1:
                        render_risk_gauge(
                            row["abuse_score"],
                            "Abuse Confidence",
                            key=f"abuse_{row['ip']}_{idx}",
                        )
                    with e2:
                        st.markdown('<div style="text-align:center; padding-top:20px;">', unsafe_allow_html=True)
                        st.metric("VirusTotal Hits", f"{int(row['vt_malicious'])} Engines")
                        st.caption(f"Reputation Score: {row['vt_reputation']}")
                        st.markdown("</div>", unsafe_allow_html=True)
                    with e3:
                        st.markdown('<div style="text-align:center; padding-top:20px;">', unsafe_allow_html=True)
                        st.metric("Reports", int(row["total_reports"]))
                        st.caption(f"Last Sync: {str(row['last_updated'])[:16]}")
                        st.markdown("</div>", unsafe_allow_html=True)


if __name__ == "__main__":
    main()