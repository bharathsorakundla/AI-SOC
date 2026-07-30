# v2/ai/ai_manager.py
import logging
from typing import List, Optional
from v2.ai.ollama_client import OllamaClient
from v2.ai.prompt_builder import PromptBuilder
from v2.ai.response_parser import ResponseParser
logger = logging.getLogger("v2.ai.manager")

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
        for a in alerts[:15]: # Limit to most recent 15 for context window safety
            alert_context += f"- {a.created_at}: {a.description} (Rule: {a.rule_id}, Lvl: {a.severity})\n"

        # Build enrichment summaries
        intel_context = "No specific IOC enrichment found."
        if enrichments:
            intel_context = "\n".join([f"IP: {e.ip} | Risk: {e.risk_level}" for e in enrichments if e])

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
{"An initial report was generated: " + report.report_number if report else "No automated report available yet."}

### INSTRUCTIONS

You are an Enterprise SOC Copilot assisting a Junior SOC Analyst.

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
List only evidence found in:
- Alerts
- Timeline
- IOC enrichment
- Previous analysis

## Analyst Recommendation
Provide practical investigation guidance.

## Recommended Next Investigation

Recommend exactly THREE investigations from this list ONLY:

• Summarize Incident
• IOC Analysis
• Root Cause
• MITRE Mapping
• Hunt Similar Alerts
• Risk Assessment
• Containment Steps
• Attack Timeline
• Executive Summary
• Explain Rule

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

        final_prompt = f"{system_prompt}\n{history_block}\n### NEW QUESTION\nAnalyst: {question}\n\nCopilot Response:"

        # Call Ollama
        logger.info(f"Querying Ollama for incident {incident.incident_id}")
        response_generator = self.client.generate(final_prompt, stream=False)

        raw_response = "".join(list(response_generator))

        analysis = self.parser.parse(raw_response)
    
        return {
            "text": raw_response,
            "analysis": analysis
    }