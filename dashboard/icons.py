import streamlit as st

SVG_ICONS = {
    "home": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1v-9.5z"/></svg>',
    "dashboard": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>',
    "alerts": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
    "incidents": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/></svg>',
    "copilot": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="7" width="16" height="11" rx="3"/><path d="M12 3v4"/><circle cx="9.5" cy="12.5" r="1.2" fill="currentColor"/><circle cx="14.5" cy="12.5" r="1.2" fill="currentColor"/><path d="M9 15.5h6"/></svg>',
    "intel": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a14.5 14.5 0 0 1 0 18"/><path d="M12 3a14.5 14.5 0 0 0 0 18"/></svg>',
    "mitre": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/></svg>',
    "reports": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8"/><path d="M8 17h6"/></svg>',
    "agents": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/></svg>',
    "settings": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
    "user": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>',
    "lock": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    "shield": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    "logout": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
    "timeline": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>',
    "check": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
    "download": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    "search": '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
    "arrow_right": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>',
}

NAV_ITEMS = [
    ("home", "Home", "Home.py", ":material/home:"),
    ("dashboard", "Dashboard", "pages/1_📊_Dashboard.py", ":material/dashboard:"),
    ("alerts", "Live Alerts", "pages/2_Live_Alerts.py", ":material/notifications:"),
    ("incidents", "Incident Manager", "pages/3_📁_Incident_Manager.py", ":material/folder:"),
    ("copilot", "SOC Copilot", "pages/4_🤖_SOC_Copilot.py", ":material/smart_toy:"),
    ("intel", "Threat Intel", "pages/5_🌍_Threat_Intel.py", ":material/public:"),
    ("mitre", "MITRE ATTACK", "pages/6_🎯_MITRE_ATTACK.py", ":material/track_changes:"),
    ("reports", "Reports", "pages/7_📄_Reports.py", ":material/description:"),
    ("agents", "Agents", "pages/8_🖥️_Agents.py", ":material/desktop_windows:"),
    ("settings", "Settings", "pages/9_⚙️_Settings.py", ":material/settings:"),
]

SIDEBAR_NAV_CSS = (
    "<style>"
    "[data-testid='stSidebarNav']{display:none!important;}"
    "section[data-testid='stSidebar']{"
    "background:linear-gradient(180deg,#0B1220 0%,#080D18 100%)!important;"
    "border-right:1px solid #1A2538!important;transition:none!important;}"
    "section[data-testid='stSidebar'] .block-container{"
    "display:block!important;min-height:auto!important;"
    "padding:0.7rem 0.65rem 0.9rem 0.65rem!important;}"
    "section[data-testid='stSidebar'] [data-testid='stSidebarHeader']{"
    "min-height:1.85rem!important;padding:0.2rem 0.45rem 0 0.45rem!important;}"
    "section[data-testid='stSidebar'] [data-testid='stSidebarUserContent']{"
    "padding-top:0.15rem!important;}"
    "section[data-testid='stSidebar'] div[data-testid='stVerticalBlock']{gap:0.24rem!important;}"
    ".soc-nav-brand{display:flex;align-items:center;gap:0.52rem;font-size:0.98rem;"
    "font-weight:700;color:#F8FAFC;padding:0.18rem 0.4rem 0.58rem 0.4rem;"
    "border-bottom:1px solid #1E293B;margin:0 0 0.48rem 0;white-space:nowrap;}"
    "section[data-testid='stSidebar'] [data-testid='stPageLink']{"
    "margin:0!important;padding:0!important;}"
    "section[data-testid='stSidebar'] [data-testid='stPageLink'] a{"
    "display:flex!important;align-items:center!important;gap:0.58rem!important;"
    "min-height:2.15rem!important;padding:0.46rem 0.72rem!important;border-radius:8px!important;"
    "border:1px solid transparent!important;border-left:3px solid transparent!important;"
    "color:#CBD5E1!important;font-size:0.86rem!important;font-weight:500!important;"
    "line-height:1.25!important;text-decoration:none!important;background:transparent!important;"
    "box-sizing:border-box!important;}"
    "section[data-testid='stSidebar'] [data-testid='stPageLink'] a:hover{"
    "background:rgba(30,41,59,0.55)!important;color:#F8FAFC!important;"
    "border-color:rgba(59,130,246,0.25)!important;}"
    "section[data-testid='stSidebar'] [data-testid='stPageLink'] a[aria-current='page']{"
    "background:rgba(30,58,138,0.45)!important;border:1px solid rgba(59,130,246,0.45)!important;"
    "border-left:3px solid #3B82F6!important;color:#60A5FA!important;font-weight:600!important;}"
    "</style>"
)


def icon_svg(name: str, size: int = 16, color: str = "#94A3B8") -> str:
    raw = SVG_ICONS.get(name, SVG_ICONS["shield"])
    sized = raw.replace('width="16"', f'width="{size}"').replace('height="16"', f'height="{size}"')
    return (
        f'<span style="display:inline-flex;align-items:center;justify-content:center;'
        f'color:{color};flex-shrink:0;line-height:1;">{sized}</span>'
    )


def render_sidebar_nav(active_key: str) -> None:
    """Renders compact sidebar navigation using uniform st.sidebar.page_link rows."""
    if not st.session_state.get("authenticated", False):
        return

    st.sidebar.markdown(SIDEBAR_NAV_CSS, unsafe_allow_html=True)

    brand_svg = icon_svg("shield", size=17, color="#3B82F6")
    st.sidebar.markdown(
        f'<div class="soc-nav-brand">{brand_svg}<span>AI-SOC</span></div>',
        unsafe_allow_html=True,
    )

    for _key, label, page_path, mat_icon in NAV_ITEMS:
        st.sidebar.page_link(page_path, label=label, icon=mat_icon)