# backend/models.py
from dataclasses import dataclass, field
from typing import List, Optional
from datetime import datetime

@dataclass(frozen=True)
class AgentInfo:
    """Metadata regarding the source agent."""
    id: str
    name: str

@dataclass(frozen=True)
class RuleInfo:
    """Metadata regarding the Wazuh rule triggered."""
    id: str
    level: int
    description: str
    groups: List[str] = field(default_factory=list)

@dataclass(frozen=True)
class MITREInfo:
    """MITRE ATT&CK mapping context."""
    tactic: List[str] = field(default_factory=list)
    technique: List[str] = field(default_factory=list)
    ids: List[str] = field(default_factory=list)

@dataclass(frozen=True)
class IOCInfo:
    """Extracted Indicators of Compromise."""
    ips: List[str] = field(default_factory=list)
    hashes: List[str] = field(default_factory=list)
    users: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)

@dataclass(frozen=True)
class EventInfo:
    """Low-level event metadata."""
    timestamp: datetime
    decoder_name: str
    full_log: str
    manager_name: str

@dataclass(frozen=True)
class NormalizedAlert:
    """The unified internal model for AI-SOC."""
    alert_id: str
    rule: RuleInfo
    event: EventInfo
    agent: AgentInfo
    mitre: MITREInfo
    iocs: IOCInfo
    raw_event: str  # Full stringified JSON for forensic integrity

