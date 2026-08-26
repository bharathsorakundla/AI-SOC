# backend/enrichment/virustotal.py
import requests
import logging
from .models import VirusTotalData

logger = logging.getLogger(__name__)

class VirusTotalProvider:
    """Enriches IOCs using VirusTotal v3 API."""
    def __init__(self, api_key: str, timeout: int = 10):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3/ip_addresses/"
        self.timeout = timeout

    def get_data(self, ip: str) -> VirusTotalData:
        if not self.api_key:
            return VirusTotalData()
        
        headers = {"x-apikey": self.api_key}
        try:
            response = requests.get(f"{self.base_url}{ip}", headers=headers, timeout=self.timeout)
            if response.status_code == 200:
                stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                return VirusTotalData(
                    malicious=stats.get("malicious", 0),
                    suspicious=stats.get("suspicious", 0),
                    harmless=stats.get("harmless", 0),
                    undetected=stats.get("undetected", 0),
                    reputation=response.json()["data"]["attributes"].get("reputation", 0),
                    link=f"https://www.virustotal.com/gui/ip-address/{ip}"
                )
        except Exception as e:
            logger.error(f"VirusTotal Error for {ip}: {e}")
        return VirusTotalData()
