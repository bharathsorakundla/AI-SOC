# correlation/timeline.py
from typing import List
from backend.models import NormalizedAlert
from .incident import TimelineEvent

class TimelineGenerator:
    """Handles chronological ordering and transformation of alerts."""

    def generate(alerts: List[NormalizedAlert]) -> List[TimelineEvent]:
        """Sorts alerts by timestamp and returns a simplified timeline view."""
        # Ensure chronological order
        sorted_alerts = sorted(alerts, key=lambda x: x.event.timestamp)
        
        return [
            TimelineEvent(
                timestamp=alert.event.timestamp,
                alert_id=alert.alert_id,
                description=alert.rule.description,
                severity=alert.rule.level
            )
            for alert in sorted_alerts
        ]
