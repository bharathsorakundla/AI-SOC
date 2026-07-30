import streamlit as st
from datetime import datetime
from typing import List, Dict, Any
from dashboard.config import SEVERITY_COLORS, BORDER_COLOR

# =============================================================================
# CHRONOLOGICAL TIMELINE COMPONENT
# =============================================================================

def render_incident_timeline(events: List[Dict[str, Any]]):
    """
    Renders a professional, vertical security incident timeline.
    Expects a list of dicts with: timestamp, action, details, and optional severity.
    """
    if not events:
        st.caption("Temporal sequence analysis unavailable for this case.")
        return

    # Timeline CSS Injection
    st.markdown("""
        <style>
        .timeline-container {
            padding-left: 20px;
            margin-top: 20px;
        }
        .timeline-item {
            position: relative;
            padding-left: 30px;
            padding-bottom: 25px;
            border-left: 2px solid #1e293b;
        }
        .timeline-item:last-child {
            border-left: 2px solid transparent;
            padding-bottom: 0;
        }
        .timeline-marker {
            position: absolute;
            left: -7px;
            top: 0;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            background: #3b82f6;
            border: 2px solid #0f172a;
            z-index: 2;
        }
        .timeline-content {
            background: rgba(30, 41, 59, 0.4);
            border: 1px solid #334155;
            padding: 12px 18px;
            border-radius: 8px;
            margin-top: -5px;
        }
        .timeline-time {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.7rem;
            color: #94a3b8;
            margin: 0;
            text-transform: uppercase;
        }
        .timeline-title {
            font-size: 0.9rem;
            font-weight: 700;
            color: #f8fafc;
            margin: 4px 0;
        }
        .timeline-details {
            font-size: 0.8rem;
            color: #64748b;
            margin: 0;
        }
        </style>
    """, unsafe_allow_html=True)

    st.markdown('<div class="timeline-container">', unsafe_allow_html=True)

    # Sort events chronologically to ensure valid attack chain visualization
    try:
        sorted_events = sorted(events, key=lambda x: str(x.get('timestamp', '')))
    except Exception:
        sorted_events = events

    for event in sorted_events:
        # Determine marker color based on severity if provided
        severity = event.get('severity', 0)
        marker_color = "#3b82f6" # Default Info Blue
        if severity >= 13: marker_color = "#ef4444"
        elif severity >= 10: marker_color = "#f97316"
        elif severity >= 7: marker_color = "#eab308"

        timestamp = str(event.get('timestamp', 'N/A'))
        # Format timestamp if it's a long ISO string
        if len(timestamp) > 19:
            timestamp = timestamp[:19].replace('T', ' ')

        st.markdown(f"""
            <div class="timeline-item">
                <div class="timeline-marker" style="background: {marker_color}; box-shadow: 0 0 8px {marker_color}66;"></div>
                <div class="timeline-content">
                    <p class="timeline-time">{timestamp}</p>
                    <p class="timeline-title">{event.get('action', 'Undefined Event')}</p>
                    <p class="timeline-details">{event.get('details', '')}</p>
                </div>
            </div>
        """, unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)

def render_alert_sequence(alerts: List[Dict[str, Any]]):
    """
    Adapter function that converts a list of raw Alert dicts into the Timeline format.
    """
    if not alerts:
        return
        
    timeline_data = []
    for a in alerts:
        # Resolve dynamic field naming from backend
        description = a.get('description', a.get('rule', {}).get('description', 'Unknown Alert'))
        agent = a.get('agent_name', a.get('agent', {}).get('name', 'Unknown Agent'))
        timestamp = a.get('created_at', a.get('timestamp', 'N/A'))
        
        timeline_data.append({
            "timestamp": timestamp,
            "action": description,
            "details": f"Source Agent: {agent} | Rule ID: {a.get('rule_id', 'N/A')}",
            "severity": a.get('severity', 0)
        })
    
    render_incident_timeline(timeline_data)