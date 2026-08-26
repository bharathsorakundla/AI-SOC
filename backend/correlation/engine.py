# correlation/engine.py
import logging
import uuid
from typing import List, Dict, Tuple
from backend.models import NormalizedAlert, IOCInfo
from .incident import Incident
from .timeline import TimelineGenerator

logger = logging.getLogger(__name__)

class CorrelationEngine:
    """Groups NormalizedAlerts into Incidents based on shared context and time."""

    def __init__(self, time_window_seconds: int = 300):
        self.time_window = time_window_seconds

    def _get_group_key(self, alert: NormalizedAlert) -> Tuple:
        """Determines the unique signature for grouping (Agent, Severity, MITRE)."""
        # We sort MITRE IDs to ensure consistent keys regardless of order in raw log
        mitre_tuple = tuple(sorted(alert.mitre.ids))
        return (alert.agent.name, alert.rule.level, mitre_tuple)

    def _aggregate_iocs(self, alerts: List[NormalizedAlert]) -> IOCInfo:
        """Flattens all IOCs from a group of alerts into unique sets."""
        ips, hashes, users, domains = set(), set(), set(), set()
        for alert in alerts:
            ips.update(alert.iocs.ips)
            hashes.update(alert.iocs.hashes)
            users.update(alert.iocs.users)
            domains.update(alert.iocs.domains)
        
        return IOCInfo(
            ips=list(ips),
            hashes=list(hashes),
            users=list(users),
            domains=list(domains)
        )

    def group_alerts(self, alerts: List[NormalizedAlert]) -> List[Incident]:
        """Correlates alerts into a list of incidents."""
        if not alerts:
            return []

        logger.info(f"Correlating {len(alerts)} alerts...")
        
        # 1. Bucket alerts by their signature key
        buckets: Dict[Tuple, List[NormalizedAlert]] = {}
        for alert in alerts:
            key = self._get_group_key(alert)
            if key not in buckets:
                buckets[key] = []
            buckets[key].append(alert)

        incidents: List[Incident] = []

        # 2. Process each bucket for temporal correlation
        for key, bucket_alerts in buckets.items():
            # Sort alerts in bucket by time to check windows
            sorted_bucket = sorted(bucket_alerts, key=lambda x: x.event.timestamp)
            
            current_group: List[NormalizedAlert] = []
            
            for alert in sorted_bucket:
                if not current_group:
                    current_group.append(alert)
                    continue
                
                # Check if alert is within the time window of the first alert in the potential incident
                time_diff = (alert.event.timestamp - current_group[0].event.timestamp).total_seconds()
                
                if abs(time_diff) <= self.time_window:
                    current_group.append(alert)
                else:
                    # Window closed, finalize this incident and start a new one
                    incidents.append(self._create_incident(current_group))
                    current_group = [alert]
            
            # Finalize the last group in the bucket
            if current_group:
                incidents.append(self._create_incident(current_group))

        logger.info(f"Created {len(incidents)} incidents from {len(alerts)} alerts.")
        return incidents

    def _create_incident(self, alerts: List[NormalizedAlert]) -> Incident:
        """Assembles a list of alerts into a single Incident object."""
        sorted_alerts = sorted(alerts, key=lambda x: x.event.timestamp)
        
        return Incident(
            incident_id=str(uuid.uuid4())[:8],
            agent_name=sorted_alerts[0].agent.name,
            severity=sorted_alerts[0].rule.level,
            start_time=sorted_alerts[0].event.timestamp,
            end_time=sorted_alerts[-1].event.timestamp,
            alert_count=len(alerts),
            mitre_ids=list(sorted_alerts[0].mitre.ids),
            ioc_summary=self._aggregate_iocs(alerts),
            timeline=TimelineGenerator.generate(alerts),
            alerts=alerts
        )
