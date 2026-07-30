# v2/reporting/models.py
from dataclasses import dataclass
from typing import List
from v2.ai.models import AIAnalysisResult
from v2.correlation.incident import Incident
from v2.enrichment.models import IOCEnrichment

@dataclass(frozen=True)
class ReportContext:
    """Consolidated context containing all data required for enterprise reporting."""
    incident: Incident
    analysis: AIAnalysisResult
    enrichments: List[IOCEnrichment]
    report_number: str