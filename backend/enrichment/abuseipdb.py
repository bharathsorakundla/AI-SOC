# backend/enrichment/abuseipdb.py
import requests
import logging
from .models import AbuseIPData

logger = logging.getLogger(__name__)

class AbuseIPDBProvider:
    """Enriches IOCs using the AbuseIPDB threat-intelligence API."""
    def __init__(self, api_key: str, timeout: int = 10):
        self.api_key = api_key
        self.url = "https://api.abuseipdb.com/api/v2/check"
        self.timeout = timeout

    def get_data(self, ip: str) -> AbuseIPData:
        if not self.api_key:
            return AbuseIPData()

        headers = {"Key": self.api_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": "90"}
        
        try:
            response = requests.get(self.url, headers=headers, params=params, timeout=self.timeout)
            if response.status_code == 200:
                data = response.json()["data"]
                return AbuseIPData(
                    confidence_score=data.get("abuseConfidenceScore", 0),
                    usage_type=data.get("usageType", "Unknown"),
                    isp=data.get("isp", "Unknown"),
                    domain=data.get("domain", "Unknown"),
                    total_reports=data.get("totalReports", 0)
                )
        except Exception as e:
            logger.error(f"AbuseIPDB Error for {ip}: {e}")
        return AbuseIPData()
