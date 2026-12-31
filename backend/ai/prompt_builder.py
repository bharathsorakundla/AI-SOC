from typing import List

from backend.correlation.incident import Incident
from backend.enrichment.models import IOCEnrichment

MISSING_EVIDENCE_MSG = "The current logs do not contain that specific detail."


class PromptBuilder:
    """Constructs a high-context, schema-enforced prompt for the LLM."""

    @staticmethod
    def build(incident: Incident, enrichments: List[IOCEnrichment]) -> str:
        timeline_lines = [
            f"- {e.timestamp}: {e.description} (Severity: {e.severity})"
            for e in incident.timeline
        ]
        timeline_str = (
            "\n".join(timeline_lines)
            if timeline_lines
            else f"- {MISSING_EVIDENCE_MSG}"
        )

        ioc_lines = []
        for ioc in enrichments:
            ioc_lines.append(
                f"IP: {ioc.ip} | "
                f"Geo: {ioc.geo.city}, {ioc.geo.country} | "
                f"VT: {ioc.vt.malicious} detections | "
                f"AbuseScore: {ioc.abuse.confidence_score}%"
            )
        ioc_context = (
            "\n".join(ioc_lines)
            if ioc_lines
            else MISSING_EVIDENCE_MSG
        )

        prompt = f"""
### INSTRUCTION

You are an Enterprise Senior SOC Analyst.

Your ONLY source of truth is the INCIDENT DATA and THREAT INTEL sections below.

STRICT RULES

1. Never invent timestamps.
2. Never invent processes.
3. Never invent users.
4. Never invent registry keys.
5. Never invent IP addresses.
6. Never invent MITRE techniques.
7. Never invent attack stages.
8. Never invent malware names.
9. Never assume the attacker performed actions that are not shown.
10. Never create timeline events that are not present.

If evidence is unavailable, write EXACTLY:

"{MISSING_EVIDENCE_MSG}"

Use ONLY the evidence provided.

Do NOT speculate.

Do NOT fabricate.

Do NOT estimate.

Do NOT use external knowledge unless it is required to explain a known Windows/Linux component.

You MUST provide your response using the EXACT TEMPLATE below.

### INCIDENT DATA
- ID: {incident.incident_id}
- Agent: {incident.agent_name}
- Initial Severity: {incident.severity}
Timeline (ONLY use these events):

{timeline_str}

Do not add additional events.
Do not reorder events.
Do not estimate missing timestamps.

### THREAT INTELLIGENCE

Use ONLY these IOC results.

If an IOC is private (RFC1918), state that it is an internal address.

Do not describe external reputation unless provided.

{ioc_context}

IMPORTANT

Every statement must be supported by the incident data above.

If evidence is missing, explicitly state:

"{MISSING_EVIDENCE_MSG}"

Never replace missing evidence with assumptions.
### TEMPLATE (FOLLOW THIS EXACTLY)
EXECUTIVE SUMMARY:
[Summary]

TECHNICAL SUMMARY:
[Details]

THREAT LEVEL:
[Critical/High/Medium/Low]

CONFIDENCE:
[0-100%]

MITRE EXPLANATION:
[Explain techniques]

ROOT CAUSE:
[Primary cause]

RECOMMENDED ACTIONS:
- item

CONTAINMENT:
- item

REMEDIATION:
- item

DETECTION IMPROVEMENTS:
- item

SOC NOTES:
[Notes]
"""
        return prompt