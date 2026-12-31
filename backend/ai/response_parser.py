import logging
import re
from typing import Dict, List

from backend.ai.models import AIAnalysisResult

logger = logging.getLogger(__name__)

MISSING_EVIDENCE_MSG = "The current logs do not contain that specific detail."


class ResponseParser:
    """
    Robust AI response parser that identifies headers by splitting the document
    into sections and mapping them to the AIAnalysisResult model.
    """

    def __init__(self):
        self.sections_map = {
            "executive_summary": "EXECUTIVE SUMMARY",
            "technical_summary": "TECHNICAL SUMMARY",
            "threat_level": "THREAT LEVEL",
            "confidence_score": "CONFIDENCE",
            "mitre_explanation": "MITRE EXPLANATION",
            "root_cause": "ROOT CAUSE",
            "recommended_actions": "RECOMMENDED ACTIONS",
            "containment_steps": "CONTAINMENT",
            "remediation_steps": "REMEDIATION",
            "detection_improvements": "DETECTION IMPROVEMENTS",
            "soc_notes": "SOC NOTES",
        }

    def parse(self, text: str) -> AIAnalysisResult:
        """
        Parses raw LLM text into a structured AIAnalysisResult object.
        """
        if not text or not text.strip():
            logger.warning("Empty LLM response received by ResponseParser.")
            return self._fallback_result()

        # 1. Identify all header positions
        found_segments = []
        seen_spans = set()

        for attr, key in self.sections_map.items():
            pattern = rf"(?:^|\n)[\s\#\d\.\-\*]*({re.escape(key)})[\s\*]*[:\-]*"
            for match in re.finditer(pattern, text, re.IGNORECASE):
                span_key = (match.start(), match.end(), attr)
                if span_key in seen_spans:
                    continue
                seen_spans.add(span_key)
                found_segments.append(
                    {
                        "attr": attr,
                        "header_key": key,
                        "start": match.start(),
                        "content_start": match.end(),
                    }
                )

        if not found_segments:
            logger.warning("No expected headings matched in LLM output.")
            return self._fallback_result(raw_summary=text.strip())

        # 2. Sort found headers by appearance order
        found_segments.sort(key=lambda x: x["start"])

        # 3. Extract text between headers, keeping non-empty values
        extracted_data: Dict[str, str] = {
            attr: MISSING_EVIDENCE_MSG for attr in self.sections_map
        }

        for i, current in enumerate(found_segments):
            end_pos = (
                found_segments[i + 1]["start"]
                if i + 1 < len(found_segments)
                else len(text)
            )
            content = text[current["content_start"] : end_pos].strip()
            # Strip leftover markdown separators/colons on the first line
            content = re.sub(r"^[\s:\-\*#]+", "", content).strip()

            logger.debug(
                "Detected heading: %s (length=%d)",
                current["header_key"],
                len(content),
            )

            attr = current["attr"]
            if content:
                # Prefer the first non-empty capture so a later empty duplicate doesn't blank it out
                if extracted_data[attr] == MISSING_EVIDENCE_MSG:
                    extracted_data[attr] = content
            else:
                logger.warning(
                    "Empty section captured for %s; keeping fallback.",
                    current["header_key"],
                )

        return AIAnalysisResult(
            executive_summary=extracted_data["executive_summary"],
            technical_summary=extracted_data["technical_summary"],
            threat_level=extracted_data["threat_level"],
            confidence_score=extracted_data["confidence_score"],
            mitre_explanation=extracted_data["mitre_explanation"],
            root_cause=extracted_data["root_cause"],
            recommended_actions=self._to_list(extracted_data["recommended_actions"]),
            containment_steps=self._to_list(extracted_data["containment_steps"]),
            remediation_steps=self._to_list(extracted_data["remediation_steps"]),
            detection_improvements=self._to_list(extracted_data["detection_improvements"]),
            soc_notes=extracted_data["soc_notes"],
        )

    def _fallback_result(self, raw_summary: str = "") -> AIAnalysisResult:
        summary = raw_summary[:1000] if raw_summary else MISSING_EVIDENCE_MSG
        return AIAnalysisResult(
            executive_summary=summary,
            technical_summary=MISSING_EVIDENCE_MSG,
            threat_level="Medium",
            confidence_score="0%",
            mitre_explanation=MISSING_EVIDENCE_MSG,
            root_cause=MISSING_EVIDENCE_MSG,
            recommended_actions=[MISSING_EVIDENCE_MSG],
            containment_steps=[MISSING_EVIDENCE_MSG],
            remediation_steps=[MISSING_EVIDENCE_MSG],
            detection_improvements=[MISSING_EVIDENCE_MSG],
            soc_notes=MISSING_EVIDENCE_MSG,
        )

    def _to_list(self, text: str) -> List[str]:
        """
        Converts a raw block of text into a clean list of strings by
        detecting common bullet/number patterns.
        """
        if not text or text == "Not Found":
            return []

        items = re.split(r"\n\s*(?:[\-\*\•]|\d+\.)\s+", "\n" + text)
        cleaned = [item.strip() for item in items if item.strip()]

        if not cleaned and len(text) > 2:
            return [text.strip()]

        return cleaned