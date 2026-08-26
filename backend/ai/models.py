# backend/ai/models.py
from dataclasses import dataclass
from typing import List

@dataclass(frozen=True)
class AIAnalysisResult:
    """The structured output of the AI analysis pipeline."""
    executive_summary: str
    technical_summary: str
    threat_level: str
    confidence_score: str
    mitre_explanation: str
    root_cause: str
    recommended_actions: List[str]
    containment_steps: List[str]
    remediation_steps: List[str]
    detection_improvements: List[str]
    soc_notes: str
