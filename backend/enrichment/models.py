# backend/enrichment/models.py
from dataclasses import dataclass, field
from typing import Optional, List

@dataclass(frozen=True)
class GeoData:
    country: str = "Unknown"
    city: str = "Unknown"
    asn: str = "Unknown"
    isp: str = "Unknown"
    latitude: float = 0.0
    longitude: float = 0.0

@dataclass(frozen=True)
class VirusTotalData:
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    link: str = ""

@dataclass(frozen=True)
class AbuseIPData:
    confidence_score: int = 0
    usage_type: str = "Unknown"
    isp: str = "Unknown"
    domain: str = "Unknown"
    total_reports: int = 0

@dataclass(frozen=True)
class IOCEnrichment:
    ip: str
    geo: GeoData = field(default_factory=GeoData)
    vt: VirusTotalData = field(default_factory=VirusTotalData)
    abuse: AbuseIPData = field(default_factory=AbuseIPData)
    risk_level: str = "Low"  # Low, Medium, High
