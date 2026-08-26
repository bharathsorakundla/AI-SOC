# backend/normalizer.py
import json
import logging
from typing import Any, Dict
from .models import (
    NormalizedAlert, AgentInfo, MITREInfo, 
    IOCInfo, RuleInfo, EventInfo
)
from . import parser

logger = logging.getLogger(__name__)

class AlertNormalizer:
    """Orchestrates the conversion of raw JSON into NormalizedAlert objects."""

    def normalize(self, raw_input: Dict[str, Any]) -> NormalizedAlert:
        """
        Unwraps input and maps it to the internal data model.
        """
        # Automatic detection of OpenSearch/Wazuh Dashboard format
        data = parser.unwrap_alert(raw_input)
        
        rule_raw = data.get("rule", {})
        agent_raw = data.get("agent", {})
        decoder_raw = data.get("decoder", {})

        # Build Agent Component
        agent = AgentInfo(
            id=agent_raw.get("id", "000"),
            name=agent_raw.get("name", "unknown")
        )

        # Build Rule Component
        rule = RuleInfo(
            id=rule_raw.get("id", "0"),
            level=int(rule_raw.get("level", 0)),
            description=rule_raw.get("description", "No description"),
            groups=rule_raw.get("groups", [])
        )

        # Build MITRE Component
        mitre_data = parser.extract_mitre(data)
        mitre = MITREInfo(
            ids=mitre_data["ids"],
            tactic=mitre_data["tactic"],
            technique=mitre_data["technique"]
        )

        # Build Event Metadata
        event = EventInfo(
            timestamp=parser.parse_wazuh_timestamp(data.get("timestamp", "")),
            decoder_name=decoder_raw.get("name", "unknown"),
            full_log=data.get("full_log", ""),
            manager_name=data.get("manager", {}).get("name", "unknown")
        )

        # IOC extraction to be implemented in a future milestone
        ioc_data = parser.extract_iocs(data)

        iocs = IOCInfo(
            ips=ioc_data["ips"]
        )

        return NormalizedAlert(
            alert_id=data.get("id", str(data.get("timestamp", "0"))),
            rule=rule,
            event=event,
            agent=agent,
            mitre=mitre,
            iocs=iocs,
            raw_event=json.dumps(data)
        )
