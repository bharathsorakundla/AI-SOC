import json
import logging

import pandas as pd
import streamlit as st

from api import SOCAPI
from auth import check_auth, render_user_profile
from config import ACCENT_BLUE, FAVICON_DATA_URI, THEME_BORDER, apply_enterprise_theme
from icons import icon_svg, render_sidebar_nav
from utils import render_empty_state

logger = logging.getLogger("SOC-Reports")

st.set_page_config(
    page_title="AI-SOC | Investigative Reports",
    page_icon=FAVICON_DATA_URI,
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "reports"

render_sidebar_nav("reports")
render_user_profile()

api = SOCAPI()

REPORTS_CSS = (
    "<style>"
    "section[data-testid='stMain']{"
    "min-width:0!important;overflow-x:clip!important;}"
    "section[data-testid='stMain'] .block-container{"
    "max-width:100%!important;padding:3.2rem 1.95rem 1.35rem 1.95rem!important;}"
    "section[data-testid='stMain'] h1{"
    "margin:0!important;font-size:2.1rem!important;font-weight:750!important;"
    "letter-spacing:-0.02em!important;color:#f8fafc!important;line-height:1.15!important;}"
    ".reports-kicker{color:#3b82f6;font-size:0.72rem;font-weight:700;letter-spacing:0.12em;"
    "text-transform:uppercase;padding-top:0.15rem;margin:0 0 0.35rem 0;line-height:1.3;}"
    ".reports-title-row{display:flex;align-items:center;gap:0.7rem;margin:0 0 0.35rem 0;}"
    ".reports-subtitle{color:#94a3b8;font-size:0.9rem;margin:0 0 0.9rem 0;line-height:1.45;}"
    ".reports-subhead{display:flex;align-items:center;gap:0.45rem;font-size:1.02rem;"
    "font-weight:700;color:#f8fafc;margin-bottom:0.55rem;}"
    ".kpi-card{background:linear-gradient(180deg,rgba(15,23,42,0.96),rgba(10,16,29,0.98));"
    "border:1px solid #1e293b;border-left:3px solid #3b82f6;border-radius:10px;"
    "padding:0.85rem 1.05rem;min-height:80px;display:flex;flex-direction:column;justify-content:space-between;}"
    ".kpi-label{font-size:0.72rem;color:#94a3b8;font-weight:600;}"
    ".kpi-value{font-size:1.6rem;font-weight:750;color:#f8fafc;line-height:1.1;margin-top:0.2rem;}"
    "section[data-testid='stMain'] div[data-testid='stVerticalBlockBorderWrapper']{"
    "background:rgba(11,18,32,0.92)!important;border:1px solid #1e293b!important;"
    "border-radius:12px!important;padding:0.95rem 1.1rem!important;}"
    ".report-index-scroll{max-height:540px;overflow-y:auto;padding-right:0.25rem;}"
    ".report-card{background:linear-gradient(180deg,rgba(16,24,40,0.94),rgba(11,17,30,0.98));"
    f"border:1px solid #1e293b;border-left:3px solid {ACCENT_BLUE};border-radius:9px;"
    "padding:0.68rem 0.85rem;margin-bottom:0.32rem;}"
    ".report-card.active{border-color:rgba(59,130,246,0.6);border-left:3px solid #60a5fa;"
    "background:rgba(30,58,138,0.24);}"
    ".report-title{font-weight:700;color:#f8fafc;font-size:0.88rem;}"
    ".report-meta{margin:0.2rem 0 0 0;font-size:0.73rem;color:#94a3b8;}"
    ".viewer-meta-strip{display:flex;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.8rem;}"
    ".meta-chip{font-family:JetBrains Mono,Consolas,monospace;font-size:0.73rem;"
    "color:#cbd5e1;background:rgba(15,23,42,0.9);border:1px solid #1e293b;"
    "padding:0.2rem 0.55rem;border-radius:999px;}"
    f".audit-card{{background:rgba(15,23,42,0.9);border:1px solid {THEME_BORDER};"
    "border-radius:12px;padding:1.15rem 1.25rem;line-height:1.6;}}"
    "</style>"
)
st.markdown(REPORTS_CSS, unsafe_allow_html=True)

st.session_state.setdefault("reports_page", 0)


@st.cache_data(ttl=30, show_spinner=False)
def load_reports_metadata():
    try:
        reports = api.get_reports()
        if not reports:
            return pd.DataFrame()
        return pd.DataFrame(reports)
    except Exception as e:
        logger.error(f"Failed to load report metadata: {e}")
        return pd.DataFrame()


@st.cache_data(ttl=120, show_spinner=False)
def load_report_artifact(report_id: str, fmt: str):
    return api.download_report(report_id, fmt)


def _subhead(icon_key: str, title: str):
    svg = icon_svg(icon_key, size=16, color="#60A5FA")
    st.markdown(f'<div class="reports-subhead">{svg}<span>{title}</span></div>', unsafe_allow_html=True)


def _kpi_card(label: str, value: str):
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">{label}</div>'
        f'<div class="kpi-value">{value}</div></div>',
        unsafe_allow_html=True,
    )


def render_reports_header(df: pd.DataFrame):
    st.markdown(
        '<div class="reports-kicker">FORENSIC DOCUMENTATION / ARTIFACTS</div>',
        unsafe_allow_html=True,
    )
    title_svg = icon_svg("reports", size=26, color="#60A5FA")
    st.markdown(
        f'<div class="reports-title-row">{title_svg}<h1>Investigative Reports</h1></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="reports-subtitle">Archive of AI-generated incident assessments, schemas, and exportable artifacts.</div>',
        unsafe_allow_html=True,
    )

    if df.empty:
        return

    m1, m2, m3, m4 = st.columns(4, gap="medium")
    with m1:
        _kpi_card("Total Reports", str(len(df)))
    with m2:
        latest_ts = pd.to_datetime(df["created_at"], errors="coerce").max()
        latest_date = latest_ts.strftime("%Y-%m-%d") if pd.notna(latest_ts) else "N/A"
        _kpi_card("Latest Generation", latest_date)
    with m3:
        _kpi_card("Storage Integrity", "SECURE")
    with m4:
        _kpi_card("Cluster Volume", "Reports/")


def main():
    df = load_reports_metadata()
    render_reports_header(df)

    if df.empty:
        render_empty_state(
            "No investigative reports generated",
            "Generate a technical assessment via the Incident Manager or SOC Copilot to populate this repository.",
        )
        return

    st.write("")
    with st.container(border=True):
        f1, f2, f3 = st.columns([2.8, 1.4, 1.0], gap="small", vertical_alignment="bottom")
        with f1:
            search_q = st.text_input("Search Report Number", placeholder="REP-INC-... or RPT-...")
        with f2:
            sort_order = st.selectbox("Sort Order", ["Newest First", "Oldest First"])
        with f3:
            page_size = st.selectbox("Per Page", [10, 25, 50], index=0)

    df["created_at"] = pd.to_datetime(df["created_at"], errors="coerce")
    ascending = sort_order == "Oldest First"
    df = df.sort_values("created_at", ascending=ascending)

    if search_q:
        df = df[df["report_number"].astype(str).str.contains(search_q, case=False, na=False)]

    if df.empty:
        st.info("No reports match the current archive filter.")
        return

    if st.session_state.get("reports_prev_page_size") != page_size:
        st.session_state.reports_page = 0
        st.session_state.reports_prev_page_size = page_size

    total_pages = max(1, (len(df) + page_size - 1) // page_size)
    st.session_state.reports_page = min(st.session_state.reports_page, total_pages - 1)
    start_idx = st.session_state.reports_page * page_size
    page_df = df.iloc[start_idx : start_idx + page_size]

    valid_ids = set(df["id"].astype(str))
    active_rep = st.session_state.get("selected_report_data")
    if not active_rep or str(active_rep.get("id")) not in valid_ids:
        active_rep = page_df.iloc[0].to_dict()
        st.session_state.selected_report_data = active_rep
    active_id = str(active_rep.get("id") or "")

    st.write("")
    col_list, col_viewer = st.columns([1.05, 2.25], gap="medium")

    with col_list:
        with st.container(border=True):
            _subhead("reports", "Document Index")
            st.caption(f"Showing {len(page_df)} of {len(df)} report(s)")

            st.markdown('<div class="report-index-scroll">', unsafe_allow_html=True)
            for _, row in page_df.iterrows():
                row_id = str(row["id"])
                is_active = row_id == active_id
                created_str = (
                    row["created_at"].strftime("%Y-%m-%d %H:%M")
                    if pd.notna(row["created_at"])
                    else "N/A"
                )
                card_cls = "report-card active" if is_active else "report-card"
                st.markdown(
                    f'<div class="{card_cls}">'
                    f'<div class="report-title">{row["report_number"]}</div>'
                    f'<p class="report-meta">Created: {created_str}</p>'
                    f"</div>",
                    unsafe_allow_html=True,
                )
                if st.button(
                    "Selected" if is_active else f"Preview {row['report_number']}",
                    key=f"v_{row_id}",
                    use_container_width=True,
                    disabled=is_active,
                ):
                    st.session_state.selected_report_data = row.to_dict()
                    st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)

            if total_pages > 1:
                st.divider()
                p1, p2, p3 = st.columns([1.0, 1.2, 1.0], gap="small", vertical_alignment="center")
                with p1:
                    if st.button(
                        "Prev",
                        disabled=(st.session_state.reports_page == 0),
                        use_container_width=True,
                        key="rep_prev",
                    ):
                        st.session_state.reports_page -= 1
                        st.rerun()
                with p2:
                    st.markdown(
                        f'<div style="text-align:center;font-size:0.78rem;color:#94a3b8;">'
                        f'{st.session_state.reports_page + 1} / {total_pages}</div>',
                        unsafe_allow_html=True,
                    )
                with p3:
                    if st.button(
                        "Next",
                        disabled=(st.session_state.reports_page >= total_pages - 1),
                        use_container_width=True,
                        key="rep_next",
                    ):
                        st.session_state.reports_page += 1
                        st.rerun()

    with col_viewer:
        report_id = str(active_rep["id"])
        created_active = pd.to_datetime(active_rep.get("created_at"), errors="coerce")
        created_label = created_active.strftime("%Y-%m-%d %H:%M:%S") if pd.notna(created_active) else "N/A"

        with st.container(border=True):
            _subhead("search", f"Technical Preview: {active_rep['report_number']}")
            st.markdown(
                f'<div class="viewer-meta-strip">'
                f'<span class="meta-chip">ID: {report_id}</span>'
                f'<span class="meta-chip">Incident: {active_rep.get("incident_id", "N/A")}</span>'
                f'<span class="meta-chip">Generated: {created_label}</span>'
                f"</div>",
                unsafe_allow_html=True,
            )

            md_bytes = load_report_artifact(report_id, "md")
            pdf_bytes = st.session_state.get(f"rep_pdf_{report_id}")
            json_bytes = st.session_state.get(f"rep_json_{report_id}")

            t1, t2, t3 = st.columns(3, gap="small")
            with t1:
                if st.button("Prepare PDF", key=f"prep_pdf_{report_id}", use_container_width=True):
                    pdf_bytes = load_report_artifact(report_id, "pdf")
                    st.session_state[f"rep_pdf_{report_id}"] = pdf_bytes
                if pdf_bytes:
                    st.download_button(
                        "Save PDF",
                        data=pdf_bytes,
                        file_name=f"{active_rep['report_number']}.pdf",
                        mime="application/pdf",
                        key=f"dl_pdf_{report_id}",
                        use_container_width=True,
                    )

            with t2:
                if md_bytes:
                    st.download_button(
                        "Download Markdown",
                        data=md_bytes,
                        file_name=f"{active_rep['report_number']}.md",
                        mime="text/markdown",
                        key=f"dl_md_{report_id}",
                        use_container_width=True,
                    )
                else:
                    st.button(
                        "MD Unavailable",
                        disabled=True,
                        use_container_width=True,
                        key=f"md_na_{report_id}",
                    )

            with t3:
                if st.button("Prepare JSON", key=f"prep_json_{report_id}", use_container_width=True):
                    json_bytes = load_report_artifact(report_id, "json")
                    st.session_state[f"rep_json_{report_id}"] = json_bytes
                if json_bytes:
                    st.download_button(
                        "Save JSON",
                        data=json_bytes,
                        file_name=f"{active_rep['report_number']}.json",
                        mime="application/json",
                        key=f"dl_json_{report_id}",
                        use_container_width=True,
                    )

            st.write("")

            t_markdown, t_schema, t_audit = st.tabs(
                ["Content View", "Schema Inspector", "Audit Metadata"]
            )

            with t_markdown:
                if md_bytes:
                    with st.container(border=True):
                        st.markdown(md_bytes.decode("utf-8"))
                else:
                    st.warning("Forensic content is not available for preview in Markdown format.")

            with t_schema:
                preview_json = json_bytes or load_report_artifact(report_id, "json")
                if preview_json:
                    try:
                        st.json(json.loads(preview_json.decode("utf-8")))
                    except Exception:
                        st.error("JSON formatting error. View raw bytes in the Download center.")
                else:
                    st.info("Technical JSON schema not found for this artifact.")

            with t_audit:
                shield_svg = icon_svg("shield", size=15, color="#60A5FA")
                st.markdown(
                    f'<div class="audit-card">'
                    f'<div style="display:flex;align-items:center;gap:0.45rem;font-weight:700;margin-bottom:0.65rem;">'
                    f'{shield_svg}<span>Artifact Audit Record</span></div>'
                    f'<p><b>Database Reference:</b> <code>{active_rep["id"]}</code></p>'
                    f'<p><b>Associated Incident ID:</b> <code>{active_rep.get("incident_id", "N/A")}</code></p>'
                    f'<hr style="border-color:{THEME_BORDER};">'
                    f'<p><b>Cluster Storage Pointers:</b></p>'
                    f'<p style="font-size:0.8rem;margin:0;"><b>PDF Path:</b> <code>{active_rep.get("pdf_path", "N/A")}</code></p>'
                    f'<p style="font-size:0.8rem;margin:0;"><b>MD Path:</b> <code>{active_rep.get("md_path", "N/A")}</code></p>'
                    f'<p style="font-size:0.8rem;margin:0;"><b>JSON Path:</b> <code>{active_rep.get("json_path", "N/A")}</code></p>'
                    f'<hr style="border-color:{THEME_BORDER};">'
                    f'<p style="font-size:0.75rem;color:#64748b;">Report generated automatically by SOC Analysis Pipeline v2.0.</p>'
                    f"</div>",
                    unsafe_allow_html=True,
                )


if __name__ == "__main__":
    main()