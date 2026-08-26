# backend/reporting/models.py
from dataclasses import dataclass
from typing import List
from backend.ai.models import AIAnalysisResult
from backend.correlation.incident import Incident
from backend.enrichment.models import IOCEnrichment

@dataclass(frozen=True)
class ReportContext:
    """Consolidated context containing all data required for enterprise reporting."""
    incident: Incident
    analysis: AIAnalysisResult
    enrichments: List[IOCEnrichment]
    report_number: str

