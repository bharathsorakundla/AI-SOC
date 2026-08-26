import time
import re
import pandas as pd
import streamlit as st

from config import PAGE_CONFIG, apply_enterprise_theme
from auth import check_auth, render_user_profile
from api import SOCAPI
from utils import severity_chip, render_empty_state, render_mitre_widget

START = time.perf_counter()

st.set_page_config(**PAGE_CONFIG)
apply_enterprise_theme()
check_auth()
st.session_state["current_page"] = "alerts"
render_user_profile()

api = SOCAPI()

st.markdown("""
<style>
.block-container{padding-top:.6rem!important;padding-bottom:.3rem!important;max-width:100%!important}
div[data-testid="stVerticalBlock"]{gap:.2rem!important}
div[data-testid="column"]{padding:0!important}
div[data-testid="stExpander"]{margin:.1rem 0!important}
h1{margin:0 0 .2rem!important}
h2,h3{margin:.15rem 0!important}
hr{margin:.25rem 0!important}
.alert-header{color:#64748b;font-size:.72rem;font-weight:700}
.alert-time{font-size:.82rem;font-family:JetBrains Mono,monospace;white-space:nowrap}
.alert-agent{font-size:.82rem;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.alert-divider{margin:.15rem 0!important;border-color:#1e293b!important}
.page-info{text-align:center;color:#94a3b8;padding:7px;font-size:.8rem}
</style>
""", unsafe_allow_html=True)

st.session_state.setdefault("page_number", 0)
st.session_state.setdefault("ai_analysis_cache", {})


# ============================================================
# SAFE VALUE HELPERS
# ============================================================

def safe(value, default=""):
    if value is None:
        return default

    if isinstance(value, (list, tuple, set)):
        return value

    if hasattr(value, "size") and value.size == 0:
        return default

    try:
        result = pd.isna(value)
        if isinstance(result, bool):
            return default if result else value

        if hasattr(result, "all"):
            try:
                return default if bool(result.all()) else value
            except (TypeError, ValueError):
                return value

    except (TypeError, ValueError):
        return value

    return value


def text_value(value, default=""):
    value = safe(value, default)

    if value is None:
        return default

    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(x) for x in value)

    return str(value)


def list_value(value):
    value = safe(value, [])

    if value is None:
        return []

    if hasattr(value, "tolist"):
        try:
            value = value.tolist()
        except Exception:
            pass

    if isinstance(value, str):
        return [value] if value.strip() else []

    if isinstance(value, (list, tuple, set)):
        return [
            str(x) for x in value
            if x is not None and str(x).strip()
        ]

    return []


# ============================================================
# ALERT NORMALIZATION
# ============================================================

def normalize_alerts(data):
    if not isinstance(data, list) or not data:
        return pd.DataFrame()

    df = pd.DataFrame(data)

    mapping = {
        "agent_name": ["agent_name", "agent", "hostname", "endpoint"],
        "severity": ["severity", "level", "rule_level"],
        "created_at": ["created_at", "timestamp", "time", "event_time"],
        "description": ["description", "message", "msg", "full_log"],
        "rule_id": ["rule_id", "rule.id"],
        "wazuh_id": ["wazuh_id", "alert_id", "id"],
        "incident_id": ["incident_id", "incident_sid"],
        "mitre_ids": ["mitre_ids"],
        "mitre_techniques": ["mitre_techniques"],
        "mitre_tactics": ["mitre_tactics"]
    }

    for target, sources in mapping.items():
        if target not in df.columns:
            for source in sources:
                if source in df.columns:
                    df[target] = df[source]
                    break

    for column in mapping:
        if column not in df.columns:
            df[column] = pd.NA

    df["created_at"] = pd.to_datetime(
        df["created_at"],
        errors="coerce"
    )

    df["severity"] = pd.to_numeric(
        df["severity"],
        errors="coerce"
    ).astype("Int64")

    return df


# ============================================================
# FILTERS
# ============================================================

def apply_filters(df):
    with st.sidebar:
        st.divider()
        st.header("🔍 SIEM Filters")

        search = st.text_input(
            "Search Logs",
            placeholder="IP, User, Description..."
        )

        minimum = st.select_slider(
            "Min Severity",
            options=[0, 3, 4, 5, 7, 8, 10, 12, 13, 15],
            value=0
        )

        agents = ["All Agents"]

        if not df.empty:
            agents += sorted({
                str(x)
                for x in df["agent_name"]
                if pd.notna(x) and str(x).strip()
            })

        selected_agent = st.selectbox(
            "Endpoint Filter",
            agents
        )

        page_size = st.selectbox(
            "Rows per page",
            [25, 50, 100, 250],
            index=2
        )

    if df.empty:
        return df, page_size

    result = df[
        df["severity"].fillna(-1) >= minimum
    ].copy()

    if selected_agent != "All Agents":
        result = result[
            result["agent_name"].astype(str) == selected_agent
        ]

    if search:
        mask = result.astype(str).apply(
            lambda col: col.str.contains(
                search,
                case=False,
                na=False,
                regex=False
            )
        ).any(axis=1)

        result = result[mask]

    return result, page_size


# ============================================================
# AI FORENSICS
# ============================================================

def render_ai(alert, index):
    alert_id = (
        text_value(alert.get("wazuh_id"))
        or text_value(alert.get("id"))
        or f"row-{index}"
    )

    incident_id = (
        text_value(alert.get("incident_sid"))
        or text_value(alert.get("incident_id"))
    )

    cached = st.session_state.ai_analysis_cache.get(alert_id)

    if cached:
        st.markdown(cached)
        return

    if not incident_id:
        st.warning("No incident ID is associated with this alert.")
        return

    if not st.button(
        "🤖 GENERATE TECHNICAL ASSESSMENT",
        key=f"ai_{alert_id}_{index}",
        width="stretch"
    ):
        return

    description = text_value(alert.get("description"))
    severity = text_value(alert.get("severity"))
    agent = text_value(alert.get("agent_name"))
    rule_id = text_value(alert.get("rule_id"))

    question = (
        "Analyze this real SOC alert using only the available "
        "telemetry. Do not invent evidence.\n\n"
        f"Description: {description}\n"
        f"Severity: {severity}\n"
        f"Agent: {agent}\n"
        f"Rule ID: {rule_id}\n\n"
        "Provide:\n"
        "1. Investigation Result\n"
        "2. Evidence\n"
        "3. Analyst Recommendation\n"
        "4. Recommended Next Investigation"
    )

    with st.status(
        "Analyzing forensic evidence...",
        expanded=True
    ) as status:
        st.write("Querying incident context...")

        response = api.chat_with_ai(
            incident_id=incident_id,
            question=question,
            history=[]
        )

        if response and not response.startswith("Error:"):
            st.session_state.ai_analysis_cache[alert_id] = response
            status.update(
                label="Analysis Complete",
                state="complete"
            )
            st.rerun()
        else:
            status.update(
                label="AI Core unavailable",
                state="error"
            )
            st.error(
                response or "The AI core did not return a response."
            )


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

def render_intel(alert):
    try:
        iocs = api.get_ioc()

        if not isinstance(iocs, list):
            iocs = []

        ips = re.findall(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            str(alert.to_dict())
        )

        matches = [
            item for item in iocs
            if isinstance(item, dict)
            and item.get("ip") in ips
        ]

        if not matches:
            st.info(
                "No intelligence enrichment available for this event."
            )
            return

        for item in matches:
            ip = text_value(item.get("ip"))

            st.markdown(f"#### Indicator: `{ip}`")

            c1, c2, c3 = st.columns(3)

            with c1:
                st.metric(
                    "Risk Level",
                    text_value(item.get("risk_level")) or "N/A"
                )

            with c2:
                vt = item.get("vt_data")
                vt = vt if isinstance(vt, dict) else {}

                st.metric(
                    "VT Detections",
                    text_value(vt.get("malicious")) or "N/A"
                )

            with c3:
                abuse = item.get("abuse_data")
                abuse = abuse if isinstance(abuse, dict) else {}

                score = text_value(
                    abuse.get("confidence_score")
                )

                st.metric(
                    "Abuse Score",
                    f"{score}%" if score else "N/A"
                )

    except Exception as exc:
        st.error(
            f"Threat intelligence lookup failed: {exc}"
        )


# ============================================================
# MITRE ATT&CK
# ============================================================

def render_mitre(alert):
    mitre_ids = list_value(
        alert.get("mitre_ids")
    )

    if mitre_ids:
        render_mitre_widget(mitre_ids)
    else:
        st.warning(
            "No TTPs mapped to this detection rule."
        )


# ============================================================
# INVESTIGATION
# ============================================================

def render_investigation(alert, index):
    t_ai, t_intel, t_mitre, t_raw = st.tabs([
        "🧠 AI FORENSICS",
        "🌐 THREAT INTEL",
        "🎯 MITRE ATT&CK",
        "🛠️ RAW DATA"
    ])

    with t_ai:
        render_ai(alert, index)

    with t_intel:
        render_intel(alert)

    with t_mitre:
        render_mitre(alert)

    with t_raw:
        st.json(alert.to_dict())


# ============================================================
# ALERT ROW
# ============================================================

def render_alert_row(row, index):
    c1, c2, c3, c4 = st.columns(
        [1.5, 1.5, 1.5, 5],
        gap="small"
    )

    timestamp = row.get("created_at")

    if pd.notna(timestamp):
        try:
            timestamp = timestamp.strftime(
                "%d-%b-%Y %H:%M:%S"
            )
        except Exception:
            timestamp = str(timestamp)
    else:
        timestamp = "N/A"

    agent = text_value(
        row.get("agent_name")
    ) or "N/A"

    description = text_value(
        row.get("description")
    ) or "N/A"

    with c1:
        st.markdown(
            f'<div class="alert-time">{timestamp}</div>',
            unsafe_allow_html=True
        )

    with c2:
        st.markdown(
            f'<div class="alert-agent">{agent}</div>',
            unsafe_allow_html=True
        )

    with c3:
        severity = safe(row.get("severity"))

        try:
            if severity != "":
                severity_chip(int(severity))
            else:
                st.write("N/A")
        except (TypeError, ValueError):
            st.write("N/A")

    with c4:
        with st.expander(description, expanded=False):
            render_investigation(row, index)

    st.markdown(
        '<hr class="alert-divider">',
        unsafe_allow_html=True
    )


# ============================================================
# MAIN
# ============================================================

def main():
    st.markdown(
        """
        <p style="color:#3b82f6;font-weight:600;margin:0;">
            SIEM / REAL-TIME MONITORING
        </p>
        """,
        unsafe_allow_html=True
    )

    st.title("SIEM Live Alerts")

    raw_alerts = api.get_alerts(limit=1000)
    df = normalize_alerts(raw_alerts)
    filtered, page_size = apply_filters(df)

    if filtered.empty:
        render_empty_state(
            "Event Stream is Silent",
            "No telemetry records are available from the backend for the current filters."
        )
        return

    csv = filtered.to_csv(
        index=False
    ).encode("utf-8")

    st.download_button(
        "📦 EXPORT CSV",
        data=csv,
        file_name="alerts_export.csv",
        mime="text/csv",
        width="stretch",
        key="live_alerts_csv_export"
    )

    if st.session_state.get("previous_page_size") != page_size:
        st.session_state.page_number = 0
        st.session_state.previous_page_size = page_size

    total_pages = max(
        1,
        (len(filtered) + page_size - 1) // page_size
    )

    st.session_state.page_number = min(
        st.session_state.page_number,
        total_pages - 1
    )

    start = st.session_state.page_number * page_size

    page_df = filtered.iloc[
        start:start + page_size
    ]

    h1, h2, h3, h4 = st.columns(
        [1.5, 1.5, 1.5, 5],
        gap="small"
    )

    h1.markdown(
        '<span class="alert-header">TIMESTAMP</span>',
        unsafe_allow_html=True
    )

    h2.markdown(
        '<span class="alert-header">AGENT</span>',
        unsafe_allow_html=True
    )

    h3.markdown(
        '<span class="alert-header">SEVERITY</span>',
        unsafe_allow_html=True
    )

    h4.markdown(
        '<span class="alert-header">DESCRIPTION</span>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<hr class="alert-divider">',
        unsafe_allow_html=True
    )

    for index, row in page_df.iterrows():
        render_alert_row(row, index)

    if total_pages > 1:
        p1, p2, p3 = st.columns([2, 2, 2])

        with p1:
            if st.button(
                "⬅️ PREV",
                width="stretch",
                disabled=st.session_state.page_number == 0,
                key="alerts_prev"
            ):
                st.session_state.page_number -= 1
                st.rerun()

        with p2:
            st.markdown(
                f'<div class="page-info">Page '
                f'{st.session_state.page_number + 1} '
                f'of {total_pages}</div>',
                unsafe_allow_html=True
            )

        with p3:
            if st.button(
                "NEXT ➡️",
                width="stretch",
                disabled=(
                    st.session_state.page_number >= total_pages - 1
                ),
                key="alerts_next"
            ):
                st.session_state.page_number += 1
                st.rerun()

    st.caption(
        f"Page render time: "
        f"{time.perf_counter() - START:.2f} sec"
    )


if __name__ == "__main__":
    main()