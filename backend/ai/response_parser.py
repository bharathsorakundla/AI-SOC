# backend/ai/response_parser.py
import re
import logging
from typing import List, Dict, Any
from backend.ai.models import AIAnalysisResult

logger = logging.getLogger(__name__)

class ResponseParser:
    """
    Robust AI response parser that identifies headers by splitting the document 
    into sections and mapping them to the AIAnalysisResult model.
    """

    def __init__(self):
        # Map internal attributes to the keywords we expect from the AI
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
            "soc_notes": "SOC NOTES"
        }

    def parse(self, text: str) -> AIAnalysisResult:
        """
        Parses raw LLM text into a structured AIAnalysisResult object.
        """
        # 1. Identify all header positions
        found_segments = []
        
        for attr, key in self.sections_map.items():
            # Pattern matches:
            # - Start of string or a newline
            # - Any amount of whitespace, hashes (#), numbers (1.), dashes (-), or stars (*)
            # - The actual keyword (case insensitive)
            # - Ending with potential stars, colons, or dashes
            pattern = rf"(?:^|\n)[\s\#\d\.\-\*]*({re.escape(key)})[\s\*]*[:\-]*"
            
            for match in re.finditer(pattern, text, re.IGNORECASE):
                found_segments.append({
                    "attr": attr,
                    "header_key": key,
                    "start": match.start(),
                    "content_start": match.end()
                })

        # 2. Sort found headers by their appearance order in the text
        found_segments.sort(key=lambda x: x["start"])

        # 3. Extract text between headers
        extracted_data = {attr: "Not Found" for attr in self.sections_map.keys()}

        for i in range(len(found_segments)):
            current = found_segments[i]
            
            # Determine where the current section's content ends
            if i + 1 < len(found_segments):
                end_pos = found_segments[i+1]["start"]
            else:
                end_pos = len(text)
            
            # Slice the content
            content = text[current["content_start"]:end_pos].strip()
            
            # Debug Output
            print(f"Detected heading: {current['header_key']}")
            print(f"Captured text length: {len(content)}")
            
            extracted_data[current["attr"]] = content
           
        # 4. Map dictionary to AIAnalysisResult dataclass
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
            soc_notes=extracted_data["soc_notes"]
        )

    def _to_list(self, text: str) -> List[str]:
        """
        Converts a raw block of text into a clean list of strings by 
        detecting common bullet/number patterns.
        """
        if not text or text == "Not Found":
            return []

        # Logic to split by bullets: -, *, â€¢ or numbers: 1. 2. 
        # We look for newlines followed by a bullet pattern
        items = re.split(r'\n\s*(?:[\-\*\â€¢]|\d+\.)\s+', "\n" + text)
        
        # Clean and filter empty entries
        cleaned = [i.strip() for i in items if i.strip()]
        
        # Fallback: if no list pattern detected, return the whole block if it exists
        if not cleaned and len(text) > 2:
            return [text.strip()]
            
        return cleaned

