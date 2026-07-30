# v2/ai/prompt_builder.py
from typing import List
from v2.correlation.incident import Incident
from v2.enrichment.models import IOCEnrichment

class PromptBuilder:
    """Constructs a high-context, schema-enforced prompt for the LLM."""

    @staticmethod
    def build(incident: Incident, enrichments: List[IOCEnrichment]) -> str:
        timeline_str = "\n".join([
            f"- {e.timestamp}: {e.description} (Severity: {e.severity})" 
            for e in incident.timeline
        ])
        
        ioc_context = ""
        for ioc in enrichments:
            ioc_context += (
                f"IP: {ioc.ip} | Geo: {ioc.geo.city}, {ioc.geo.country} | "
                f"VT: {ioc.vt.malicious} detections | AbuseScore: {ioc.abuse.confidence_score}%\n"
            )

        prompt = f"""
### INSTRUCTION
You are a Senior SOC Analyst. Analyze the Incident below.
You MUST provide your response using the EXACT labels provided in the TEMPLATE section.
Do NOT use Markdown tables. 

### INCIDENT DATA
- ID: {incident.incident_id}
- Agent: {incident.agent_name}
- Initial Severity: {incident.severity}
- Timeline:
{timeline_str}

### THREAT INTEL (IOCs)
{ioc_context}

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