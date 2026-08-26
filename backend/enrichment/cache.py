# backend/enrichment/cache.py
from typing import Dict, Optional
from .models import IOCEnrichment

class EnrichmentCache:
    """In-memory cache to prevent redundant API calls."""
    def __init__(self):
        self._cache: Dict[str, IOCEnrichment] = {}

    def get(self, ip: str) -> Optional[IOCEnrichment]:
        return self._cache.get(ip)

    def set(self, ip: str, data: IOCEnrichment):
        self._cache[ip] = data
