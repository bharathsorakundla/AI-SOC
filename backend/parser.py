# backend/parser.py
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

logger = logging.getLogger(__name__)
import re

IP_REGEX = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"


def extract_iocs(data):
    text = " ".join([
        str(data.get("full_log", "")),
        str(data.get("rule", {}).get("description", "")),
        str(data)
    ])

    ips = list(set(re.findall(IP_REGEX, text)))

    return {
        "ips": ips
    }

def unwrap_alert(raw_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Detects if the alert is wrapped in an OpenSearch '_source' envelope.
    Returns the core Wazuh alert data.
    """
    if "_source" in raw_data and isinstance(raw_data["_source"], dict):
        return raw_data["_source"]
    return raw_data

def parse_wazuh_timestamp(ts_str: str) -> datetime:
    """
    Parses Wazuh/OpenSearch timestamps.
    Converts '+0000' to '+00:00' for datetime.fromisoformat compliance.
    """
    if not ts_str:
        return datetime.now(timezone.utc)
    
    try:
        # Convert 2026-07-05T06:28:50.386+0000 -> 2026-07-05T06:28:50.386+00:00
        if ts_str.endswith("0000"):
            ts_str = ts_str[:-4] + "00:00"
        return datetime.fromisoformat(ts_str)
    except (ValueError, TypeError) as e:
        logger.warning(f"Timestamp parsing failed for '{ts_str}': {e}")
        return datetime.now(timezone.utc)

def determine_os_platform(data: Dict[str, Any]) -> str:
    """Detects platform via rule groups in the unwrapped data."""
    groups = data.get("rule", {}).get("groups", [])
    if "windows" in groups:
        return "windows"
    if any(g in groups for g in ["linux", "syslog", "auditd"]):
        return "linux"
    return "unknown"

def extract_mitre(data: Dict[str, Any]) -> Dict[str, List[str]]:
    """Safely extracts MITRE ATT&CK fields from rule metadata."""
    mitre = data.get("rule", {}).get("mitre", {})
    return {
        "ids": mitre.get("id", []),
        "tactic": mitre.get("tactic", []),
        "technique": mitre.get("technique", [])
    }
