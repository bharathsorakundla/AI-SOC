# backend/ai/ai_manager.py
import logging
from typing import Dict, List

from backend.ai.ollama_client import OllamaClient
from backend.ai.prompt_builder import PromptBuilder
from backend.ai.response_parser import ResponseParser

logger = logging.getLogger("backend.ai.manager")


class AIManager:
    """Manages AI interactions for both automated reporting and interactive chat."""

    def __init__(self, model: str = "llama3.2:3b"):
        self.client = OllamaClient(model=model)
        self.builder = PromptBuilder()
        self.parser = ResponseParser()

    def analyze_incident(self, incident, enrichments, stream=False):
        """
        Automated AI analysis used by the SOC processing pipeline.
        Returns:
            (AIAnalysisResult, raw_response, prompt)
        """
        prompt = self.builder.build(incident, enrichments)

        logger.info(f"Running AI analysis for incident {incident.incident_id}")

        response_generator = self.client.generate(prompt, stream=stream)
        raw_response = "".join(response_generator if stream else list(response_generator))

        analysis = self.parser.parse(raw_response)
        return analysis, raw_response, prompt

    def chat_with_context(
        self,
        incident,
        alerts,
        enrichments,
        report,
        question,
        history,
    ) -> Dict:
        """
        Constructs a high-context prompt and queries the local LLM.
        """
        alert_context = ""
        for idx, a in enumerate(alerts[:15], start=1):
            alert_context += (
                f"\nALERT {idx}\n"
                f"Timestamp: {a.created_at}\n"
                f"Rule ID: {a.rule_id}\n"
                f"Severity: {a.severity}\n"
                f"Description: {a.description}\n"
                f"Agent: {incident.agent_name}\n"
                "--------------------------------\n"
            )

        intel_context = ""
        for idx, e in enumerate(enrichments, start=1):
            geo = e.geo_data or {}
            vt = e.vt_data or {}
            abuse = e.abuse_data or {}

            intel_context += (
                f"\nIOC {idx}\n"
                f"IP: {e.ip}\n"
                f"Risk: {e.risk_level}\n"
                f"Geo: {geo.get('city', 'Unknown')}, {geo.get('country', 'Unknown')}\n"
                f"VirusTotal: Malicious: {vt.get('malicious', 0)}\n"
                f"AbuseIPDB: Confidence: {abuse.get('confidence_score', 0)}%\n"
                "--------------------------------\n"
            )

        q = (question or "").lower()
        if "timeline" in q or "chronological" in q:
            mode = "timeline"
        elif "mitre" in q:
            mode = "mitre"
        elif "ioc" in q or "ip" in q or "hash" in q:
            mode = "ioc"
        elif "rule" in q:
            mode = "rule"
        elif "summary" in q:
            mode = "summary"
        elif "root cause" in q:
            mode = "root_cause"
        else:
            mode = "general"

        extra_instructions = {
            "timeline": "Focus ONLY on building a chronological timeline in observed order.",
            "ioc": "Focus ONLY on IOC reputation and state whether each IP is private or public.",
            "mitre": "Focus ONLY on MITRE ATT&CK mapping for observed detections.",
            "rule": "Explain ONLY why the Wazuh rule triggered.",
            "summary": "Produce a concise executive summary without unnecessary detail.",
            "root_cause": "Determine the most likely root cause using ONLY the provided evidence.",
            "general": "Answer directly using ONLY the provided telemetry.",
        }
        extra_instruction = extra_instructions[mode]

        report_line = (
            f"An initial report was generated: {report.report_number}"
            if report
            else "No automated report available yet."
        )

        system_prompt = f"""
### ROLE
You are a Senior SOC Analyst and Incident Responder.

### INCIDENT OVERVIEW
- Incident ID: {incident.incident_id}
- Hostname/Agent: {incident.agent_name}
- Incident Severity: {incident.severity}
- Report Status: {report_line}

### DETECTED ALERTS
{alert_context or "The current logs do not contain that specific detail."}

### THREAT INTELLIGENCE
{intel_context or "The current logs do not contain that specific detail."}

### STRICT RULES
- Use ONLY the evidence above. Never invent timestamps, alerts, processes, users, IPs, or MITRE IDs.
- Treat Wazuh alerts as detections, not confirmed compromise.
- If evidence is missing, write EXACTLY: "The current logs do not contain that specific detail."

### REQUIRED FORMAT
## Investigation Result
## Evidence
## Analyst Recommendation
## Recommended Next Investigation
(Recommend exactly THREE from: Summarize Incident, IOC Analysis, Root Cause, MITRE Mapping, Hunt Similar Alerts, Risk Assessment, Containment Steps, Attack Timeline, Executive Summary, Explain Rule.)

End with: What would you like to investigate next?
"""

        history_block = "\n### CONVERSATION HISTORY\n"
        for msg in (history or [])[-5:]:
            role = "Analyst" if msg.get("role") == "user" else "Copilot"
            history_block += f"{role}: {msg.get('content', '')}\n"

        final_prompt = f"""
{system_prompt}

### TASK
{extra_instruction}
{history_block}

### NEW QUESTION
Analyst:
{question}

Copilot Response:
"""

        logger.info(f"Querying Ollama for incident {incident.incident_id}")
        response_generator = self.client.generate(final_prompt, stream=False)
        raw_response = "".join(list(response_generator)).strip()

        return {
            "text": raw_response,
            "analysis": None,
        }