# backend/enrichment/manager.py
import os
import logging
from typing import List
from dotenv import load_dotenv

from .models import IOCEnrichment
from .cache import EnrichmentCache
from .geoip import GeoIPProvider
from .virustotal import VirusTotalProvider
from .abuseipdb import AbuseIPDBProvider

load_dotenv()
logger = logging.getLogger(__name__)

class EnrichmentManager:
    """Coordinates multiple intelligence providers to enrich IOCs."""
    def __init__(self):
        self.cache = EnrichmentCache()
        self.geoip = GeoIPProvider()
        self.vt = VirusTotalProvider(os.getenv("VIRUSTOTAL_API_KEY", ""))
        self.abuse = AbuseIPDBProvider(os.getenv("ABUSEIPDB_API_KEY", ""))

    def _calculate_risk(self, vt: int, abuse_score: int) -> str:
        """Heuristic to determine overall risk level."""
        if vt > 3 or abuse_score > 50:
            return "High"
        if vt > 0 or abuse_score > 10:
            return "Medium"
        return "Low"

    def enrich_ip(self, ip: str) -> IOCEnrichment:
        """Orchestrates enrichment for a single IP with caching."""
        cached = self.cache.get(ip)
        if cached:
            logger.info(f"Returning cached enrichment for {ip}")
            return cached

        logger.info(f"Enriching IP: {ip}")
        
        # Concurrent fetching simulation (sequential for stability in backend.3)
        geo_res = self.geoip.get_data(ip)
        vt_res = self.vt.get_data(ip)
        abuse_res = self.abuse.get_data(ip)

        risk = self._calculate_risk(vt_res.malicious, abuse_res.confidence_score)

        enrichment = IOCEnrichment(
            ip=ip,
            geo=geo_res,
            vt=vt_res,
            abuse=abuse_res,
            risk_level=risk
        )

        self.cache.set(ip, enrichment)
        return enrichment

