from types import SimpleNamespace

from backend.correlation.incident import (
    Incident as CorrelationIncident,
    TimelineEvent,
)


def build_report_incident(db_incident):
    """
    Converts the SQLAlchemy Incident model into the Correlation Incident
    expected by the reporting subsystem.

    The incident is built only from the alerts actually associated with
    this database incident.
    """

    timeline = []

    # -------------------------------------------------------------------------
    # Build chronological timeline from the incident's real alerts
    # -------------------------------------------------------------------------

    alerts = sorted(
        db_incident.alerts,
        key=lambda a: a.created_at,
    )

    for alert in alerts:
        timeline.append(
            TimelineEvent(
                timestamp=alert.timestamp or alert.created_at,
                alert_id=alert.wazuh_id,
                description=alert.description,
                severity=alert.severity,
            )
        )

    # -------------------------------------------------------------------------
    # Collect MITRE ATT&CK IDs from the actual alerts belonging to
    # this incident.
    # -------------------------------------------------------------------------

    mitre_ids = sorted(
        {
            mitre_id
            for alert in alerts
            for mitre_id in (alert.mitre_ids or [])
            if mitre_id
        }
    )

    # -------------------------------------------------------------------------
    # Collect IOC IPs from the actual alerts belonging to this incident.
    # -------------------------------------------------------------------------

    ioc_ips = sorted(
        {
            ip
            for alert in alerts
            for ip in (alert.ioc_ips or [])
            if ip
        }
    )

    # -------------------------------------------------------------------------
    # Build the reporting incident.
    #
    # ioc_summary remains a SimpleNamespace because the existing
    # correlation/reporting model expects an object here.
    # -------------------------------------------------------------------------

    return CorrelationIncident(
        incident_id=db_incident.incident_id,
        agent_name=db_incident.agent_name,
        severity=db_incident.severity,
        start_time=db_incident.start_time,
        end_time=db_incident.end_time,
        alert_count=len(alerts),

        mitre_ids=mitre_ids,

        ioc_summary=SimpleNamespace(
            ips=ioc_ips,
        ),

        timeline=timeline,

        # Keep the original database alert objects available
        # to the reporting subsystem.
        alerts=alerts,
    )