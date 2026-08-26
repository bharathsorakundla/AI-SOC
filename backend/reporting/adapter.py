from types import SimpleNamespace

from backend.correlation.incident import Incident as CorrelationIncident, TimelineEvent


def build_report_incident(db_incident):
    """
    Converts the SQLAlchemy Incident model into the Correlation Incident
    expected by the reporting subsystem.
    """

    timeline = []

    for alert in sorted(db_incident.alerts, key=lambda a: a.created_at):
        timeline.append(
            TimelineEvent(
                timestamp=alert.created_at,
                alert_id=alert.wazuh_id,
                description=alert.description,
                severity=alert.severity,
            )
        )

    return CorrelationIncident(
        incident_id=db_incident.incident_id,
        agent_name=db_incident.agent_name,
        severity=db_incident.severity,
        start_time=db_incident.start_time,
        end_time=db_incident.end_time,
        alert_count=len(db_incident.alerts),

        # Temporary placeholders until MITRE correlation is stored
        mitre_ids=[],
        ioc_summary=SimpleNamespace(),

        timeline=timeline,

        # Keep original alerts
        alerts=db_incident.alerts,
    )
