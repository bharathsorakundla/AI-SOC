# backend/api/routes/analysis.py

import logging
import uuid
from typing import Dict, List

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.ai.models import AIAnalysisResult
from backend.api import crud, schemas
from backend.api.auth import get_current_user
from backend.api.db_models import Incident
from backend.api.dependencies import get_ai_manager
from backend.api.session import get_db
from backend.reporting.adapter import build_report_incident
from backend.reporting.ioc_adapter import build_report_iocs
from backend.reporting.models import ReportContext
from backend.reporting.report_manager import ReportManager

logger = logging.getLogger("backend.api.analysis")

router = APIRouter(tags=["AI Analysis"])


class ChatRequest(BaseModel):
    """Schema matching the frontend Copilot payload."""

    incident_id: str
    question: str
    history: List[Dict[str, str]] = Field(default_factory=list)


@router.get(
    "",
    response_model=List[schemas.AnalysisHistoryResponse],
)
async def read_analysis_history(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Retrieve historical AI SOC analyses."""
    try:
        raw_history = crud.get_analysis_history(
            db,
            skip=skip,
            limit=limit,
        )

        formatted_history = []
        for row in raw_history:
            analysis_obj = row[0]
            inc_id_str = row[1]

            formatted_history.append(
                {
                    "incident_id": inc_id_str,
                    "threat_level": analysis_obj.threat_level,
                    "confidence_score": analysis_obj.confidence_score,
                    "model_name": analysis_obj.model_name,
                    "created_at": analysis_obj.created_at,
                    "ai_response": analysis_obj.ai_response,
                }
            )

        return formatted_history

    except Exception as e:
        logger.error(f"Error in GET /analysis: {e}", exc_info=True)
        return []


@router.post("/chat")
async def chat_analysis(
    request: ChatRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
    ai_manager=Depends(get_ai_manager),
):
    """
    Interactive SOC Copilot endpoint.
    Resolves the selected incident first and scopes alerts, IOCs, and reports to it.
    """
    try:
        logger.info("=" * 60)
        logger.info(f"REQUEST INCIDENT ID: {request.incident_id}")
        logger.info("=" * 60)

        incident = None

        try:
            inc_uuid = uuid.UUID(request.incident_id)
            incident = db.get(Incident, inc_uuid)
        except ValueError:
            pass

        if incident is None:
            logger.info(f"Searching by SID: {request.incident_id}")
            incident = crud.get_incident_by_sid(db, request.incident_id)

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail=f"Incident {request.incident_id} not found.",
            )

        logger.info(f"Resolved incident UUID: {incident.id}")
        logger.info(f"Resolved incident SID: {incident.incident_id}")

        alerts = crud.get_alerts_by_incident(db, incident_id=incident.id)

        incident_ioc_ips = sorted(
            {
                ip
                for alert in alerts
                for ip in (alert.ioc_ips or [])
                if ip
            }
        )

        incident_enrichments = []
        for ip in incident_ioc_ips:
            enrichment = crud.get_ioc_enrichment(db, ip)
            if enrichment:
                incident_enrichments.append(enrichment)

        logger.info(f"Incident alerts: {len(alerts)}")
        logger.info(f"Incident IOC IPs: {incident_ioc_ips}")
        logger.info(f"Incident enrichments: {len(incident_enrichments)}")

        report = crud.get_report_by_incident(db, incident_id=incident.id)

        question = request.question.strip().lower()

        greetings = {
            "hi", "hello", "hey",
            "good morning", "good afternoon", "good evening",
        }
        thanks = {"thanks", "thank you", "thx"}
        exit_words = {"bye", "exit", "quit"}

        if question in greetings:
            return {
                "response": (
                    "Hello. I am the AI-SOC Enterprise Copilot. "
                    "Select an incident or ask a question about the current investigation."
                )
            }
        if question in thanks:
            return {"response": "You're welcome."}
        if question in exit_words:
            return {"response": "Investigation session ended."}
        if question in {"your name", "who are you"}:
            return {"response": "I am AI-SOC Enterprise Copilot."}

        ai_result = ai_manager.chat_with_context(
            incident=incident,
            alerts=alerts,
            enrichments=incident_enrichments,
            report=report,
            question=request.question,
            history=request.history,
        )

        ai_response = ai_result["text"]
        analysis = ai_result.get("analysis")

        if analysis is None:
            analysis = AIAnalysisResult(
                executive_summary=ai_response[:500] or "Copilot interaction recorded.",
                technical_summary="Interactive SOC Copilot response.",
                threat_level="Medium",
                confidence_score="N/A",
                mitre_explanation="See Copilot response.",
                root_cause="See Copilot response.",
                recommended_actions=[],
                containment_steps=[],
                remediation_steps=[],
                detection_improvements=[],
                soc_notes="Generated via SOC Copilot chat.",
            )

        try:
            model_name = getattr(
                getattr(ai_manager, "client", None),
                "model",
                "llama3.2:3b",
            )

            crud.create_analysis_history(
                db=db,
                incident_id=incident.id,
                model_name=model_name,
                raw_prompt=request.question,
                ai_response=ai_response,
                threat_level=analysis.threat_level,
                confidence_score=str(analysis.confidence_score),
            )

            report_number = f"REP-{incident.incident_id}"
            report_incident = build_report_incident(incident)
            report_iocs = build_report_iocs(incident_enrichments)

            context = ReportContext(
                incident=report_incident,
                analysis=analysis,
                enrichments=report_iocs,
                report_number=report_number,
            )

            manager = ReportManager()
            paths = manager.generate_all(context)

            existing = crud.get_report_by_incident(db, incident_id=incident.id)
            if existing:
                crud.update_report(
                    db=db,
                    report=existing,
                    md_path=paths["md_path"],
                    pdf_path=paths["pdf_path"],
                    json_path=paths["json_path"],
                )
            else:
                crud.create_report(
                    db=db,
                    incident_id=incident.id,
                    report_number=report_number,
                    md_path=paths["md_path"],
                    pdf_path=paths["pdf_path"],
                    json_path=paths["json_path"],
                )

            db.commit()

        except Exception as log_error:
            db.rollback()
            logger.warning(
                f"Failed to record analysis/report: {log_error}",
                exc_info=True,
            )

        return {"response": ai_response}

    except HTTPException:
        raise

    except Exception as e:
        logger.error(f"Error executing AI Chat Copilot: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="The AI engine failed to process the chat request.",
        )