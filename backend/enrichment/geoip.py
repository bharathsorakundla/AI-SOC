# backend/enrichment/geoip.py
import requests
import logging
from .models import GeoData

logger = logging.getLogger(__name__)

class GeoIPProvider:
    """Provides Geographical data for IPs using ip-api.com (Free tier)."""
    def __init__(self, timeout: int = 5):
        self.url = "http://ip-api.com/json/"
        self.timeout = timeout

    def get_data(self, ip: str) -> GeoData:
        try:
            response = requests.get(f"{self.url}{ip}", timeout=self.timeout)
            response.raise_for_status()
            data = response.json()
            if data.get("status") == "success":
                return GeoData(
                    country=data.get("country", "Unknown"),
                    city=data.get("city", "Unknown"),
                    asn=data.get("as", "Unknown"),
                    isp=data.get("isp", "Unknown"),
                    latitude=data.get("lat", 0.0),
                    longitude=data.get("lon", 0.0)
                )
        except Exception as e:
            logger.error(f"GeoIP Error for {ip}: {e}")
        return GeoData()
