# correlation/incident.py
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Set
from backend.models import NormalizedAlert, IOCInfo

@dataclass
class TimelineEvent:
    """A simplified chronological entry for an incident timeline."""
    timestamp: datetime
    alert_id: str
    description: str
    severity: int

@dataclass
class Incident:
    """Represents a correlated group of security alerts."""
    incident_id: str
    agent_name: str
    severity: int
    start_time: datetime
    end_time: datetime
    alert_count: int
    mitre_ids: List[str]
    ioc_summary: IOCInfo
    timeline: List[TimelineEvent]
    alerts: List[NormalizedAlert] = field(repr=False)

    def __post_init__(self):
        """Metadata is calculated during engine processing, handled here for integrity."""
        pass
