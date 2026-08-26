# backend/api/dependencies.py
import logging

# Absolute imports from the backend package
from backend.normalizer import AlertNormalizer
from backend.correlation.engine import CorrelationEngine
from backend.enrichment.manager import EnrichmentManager
from backend.ai.ai_manager import AIManager
from backend.reporting.report_manager import ReportManager

logger = logging.getLogger(__name__)

# Singletons for heavy-weight engine instances to preserve state/cache
_normalizer = AlertNormalizer()
_correlation_engine = CorrelationEngine(time_window_seconds=300)
_enrichment_manager = EnrichmentManager()
_ai_manager = AIManager(model="llama3.2:3b")
_report_manager = ReportManager(output_dir="reports")

def get_normalizer() -> AlertNormalizer:
    return _normalizer

def get_correlation_engine() -> CorrelationEngine:
    return _correlation_engine

def get_enrichment_manager() -> EnrichmentManager:
    return _enrichment_manager

def get_ai_manager() -> AIManager:
    return _ai_manager

def get_report_manager() -> ReportManager:
    return _report_manager


