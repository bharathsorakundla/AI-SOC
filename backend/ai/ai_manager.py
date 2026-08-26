# backend/ai/ai_manager.py
import logging
from typing import List, Optional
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

        # Build the incident prompt
        prompt = self.builder.build(
            incident,
            enrichments,
        )

        logger.info(
            f"Running AI analysis for incident {incident.incident_id}"
        )

        # Query Ollama
        response_generator = self.client.generate(
            prompt,
            stream=stream,
        )

        if stream:
            raw_response = "".join(response_generator)
        else:
            raw_response = "".join(list(response_generator))

        # Parse the response into AIAnalysisResult
        analysis = self.parser.parse(raw_response)

        return (
            analysis,
            raw_response,
            prompt,
        )

    def chat_with_context(self, incident, alerts, enrichments, report, question, history) -> str:
        """
        Constructs a high-context prompt and queries the local LLM.
        """
        
        # Build technical alert summaries for the prompt
        alert_context = ""
        for idx, a in enumerate(alerts[:15], start=1):
            alert_context += f"""
        ALERT {idx}

        Timestamp:
        {a.created_at}

        Rule ID:
        {a.rule_id}

        Severity:
        {a.severity}

        Description:
        {a.description}

        Agent:  
        {incident.agent_name}

        --------------------------------
        """

        intel_context = ""

        for idx, e in enumerate(enrichments, start=1):

            geo = e.geo_data or {}
            vt = e.vt_data or {}
            abuse = e.abuse_data or {}

            intel_context += f"""
            IOC {idx}

            IP:
            {e.ip}

            Risk:
            {e.risk_level}

            Geo:
            {geo.get("city", "Unknown")}, {geo.get("country", "Unknown")}

            VirusTotal:
            Malicious: {vt.get("malicious", 0)}

            AbuseIPDB:
            Confidence: {abuse.get("confidence_score", 0)}%

            --------------------------------
            """
        q = question.lower()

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
        extra_instruction = ""

        if mode == "timeline":
            extra_instruction = """
        Focus ONLY on building a chronological timeline.

        Do not explain MITRE.

        Do not explain IOCs.

        Do not recommend containment unless asked.

        Only describe the order of observed events.
        """

        elif mode == "ioc":
            extra_instruction = """
        Focus ONLY on IOC reputation.

        Explain every IP or hash.

        State whether an IP is private or public.

        Do not discuss unrelated alerts.
        """

        elif mode == "mitre":
            extra_instruction = """
        Focus ONLY on MITRE ATT&CK mapping.

        Explain every detected ATT&CK technique.

        Do not summarize the incident.
        """

        elif mode == "rule":
            extra_instruction = """
        Explain ONLY why the Wazuh rule triggered.

        Do not investigate the incident unless requested.
        """

        elif mode == "summary":
            extra_instruction = """
        Produce a concise executive summary.

        Do not include unnecessary technical detail.
        """

        elif mode == "root_cause":
            extra_instruction = """
        Determine the most likely root cause using ONLY the provided evidence.

        Do not speculate.
        """
        # Construct the specialized SOC Analyst System Prompt
        system_prompt = f"""
### ROLE
You are a Senior SOC Analyst and Incident Responder. 

### INCIDENT OVERVIEW
- Incident ID: {incident.incident_id}
- Hostname/Agent: {incident.agent_name}
- Incident Severity: {incident.severity}
- Detected Alerts:
{alert_context}

### THREAT INTELLIGENCE
{intel_context}

### PREVIOUS ANALYSIS
##############################

GROUND TRUTH

The ALERTS section above is the ONLY source of technical evidence.

Every answer MUST be supported by those alerts.

If a timestamp, process, user, command, IP, registry key, or MITRE technique is not shown above, answer exactly:

"The current logs do not contain that specific detail."

Never invent additional events.

Never change alert severity.

Never create additional timeline entries.

Never classify activity as malicious unless the alerts explicitly support it.

##############################
{"An initial report was generated: " + report.report_number if report else "No automated report available yet."}

### INSTRUCTIONS

You are an Enterprise SOC Copilot assisting a SOC Analyst.

Your ONLY source of truth is:

- Incident Overview
- Detected Alerts
- Threat Intelligence
- Previous Analysis
- Conversation History

STRICT RULES

1. Never invent timestamps.
2. Never invent alerts.
3. Never invent Windows events.
4. Never invent Linux events.
5. Never invent processes.
6. Never invent registry keys.
7. Never invent IP addresses.
8. Never invent users.
9. Never invent hashes.
10. Never invent MITRE techniques.
11. Never invent attack stages.
12. Never infer actions that are not explicitly shown.
13. Never describe an alert as malicious unless the evidence explicitly indicates malicious activity.
14. Do not interpret a Windows system component as malicious by itself.
15. Distinguish between a detection and a confirmed compromise.

If information is unavailable, reply EXACTLY:

"The current logs do not contain that specific detail."

Every conclusion MUST reference evidence from:

- Alerts
- Timeline
- IOC enrichment
- Previous analysis

If evidence does not exist, explicitly state that it is unavailable.

Never guess.

Never speculate.

Never fabricate.

Never estimate.

Never use outside knowledge to explain what happened.
When discussing alerts:

- Treat Wazuh alerts as detections, not proof of compromise.
- Explain what the alert means.
- Clearly separate observed facts from possible interpretations.
- If malicious activity cannot be confirmed, explicitly state that the current telemetry does not confirm compromise.
You may explain what a Windows component is, but never claim it was exploited unless the logs prove it.

Your objectives are:

1. Answer the analyst's question accurately.
2. Explain the evidence supporting your conclusion.
3. Recommend the next logical investigation step.
4. Guide the analyst through the investigation until the incident is fully understood.

Rules:

- Use ONLY the incident, alerts, threat intelligence, previous analysis and conversation history provided.
- Never invent evidence.
- Never fabricate logs, IP addresses, MITRE techniques, users, processes or recommendations.
- If information is unavailable, state:
  "The current logs do not contain that specific detail."
- Explain why you reached each conclusion.
- Be concise, technical and practical.
- Do not repeat the previous response unless the analyst explicitly asks for it.
- If the analyst asks a follow-up question, answer only that question while using previous conversation context.
- If the analyst replies with "yes", "continue", "next", or "go ahead", continue with the highest-priority investigation previously recommended.

Always use the following response format.

## Investigation Result
Provide a direct answer.

## Evidence

Quote the evidence exactly.

For every item include:

- Timestamp
- Rule ID
- Severity
- Alert Description

Example:

2026-08-01 09:12:07
Rule: 92058
Severity: 12
Description: Application Compatibility Database launched

Do not summarize if the exact values are available.

Do not summarize events that are not present.

Quote timestamps exactly as provided.
- Alerts
- Timeline
- IOC enrichment
- Previous analysis

## Analyst Recommendation
Recommend only actions justified by the evidence.

If there is insufficient evidence to isolate a host, say so.

Do not recommend malware removal, containment or reimaging unless the evidence supports it.

## Recommended Next Investigation

Recommend exactly THREE investigations from this list ONLY:

â€¢ Summarize Incident
â€¢ IOC Analysis
â€¢ Root Cause
â€¢ MITRE Mapping
â€¢ Hunt Similar Alerts
â€¢ Risk Assessment
â€¢ Containment Steps
â€¢ Attack Timeline
â€¢ Executive Summary
â€¢ Explain Rule

For each recommendation provide:

Investigation:
Reason:

Do not recommend investigations outside this list.

Finish every response with:

What would you like to investigate next?

Do not repeat the previous answer unless explicitly requested.
"""

        # Construct History context
        history_block = "\n### CONVERSATION HISTORY\n"
        for msg in history[-5:]: # Keep last 5 messages for short-term memory
            role = "Analyst" if msg['role'] == 'user' else "Copilot"
            history_block += f"{role}: {msg['content']}\n"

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

        # Call Ollama
        logger.info(f"Querying Ollama for incident {incident.incident_id}")
        response_generator = self.client.generate(final_prompt, stream=False)

        raw_response = "".join(list(response_generator))

        analysis = self.parser.parse(raw_response)
    
        return {
            "text": raw_response,
            "analysis": analysis
    }

