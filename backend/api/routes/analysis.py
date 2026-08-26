# backend/api/routes/analysis.py
import logging
import uuid
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from pydantic import BaseModel
from backend.correlation import incident
from backend.reporting.adapter import build_report_incident
from backend.api.session import get_db
from backend.api import crud, schemas
from backend.api.auth import get_current_user
from backend.api.dependencies import get_ai_manager
from backend.api.db_models import Incident
from backend.reporting.models import ReportContext
from backend.reporting.report_manager import ReportManager
from backend.reporting.ioc_adapter import build_report_iocs

logger = logging.getLogger("backend.api.analysis")
router = APIRouter(tags=["AI Analysis"])

class ChatRequest(BaseModel):
    """Schema matching the frontend Copilot payload."""
    incident_id: str
    question: str
    history: List[Dict[str, str]] = []

@router.get("", response_model=List[schemas.AnalysisHistoryResponse])
async def read_analysis_history(
    skip: int = 0, 
    limit: int = 100, 
    db: Session = Depends(get_db), 
    current_user = Depends(get_current_user)
):
    """
    Retrieves historical AI SOC analyses.
    FIX: Corrected manual mapping for Joined Query results to prevent Pydantic errors.
    """
    try:
        raw_history = crud.get_analysis_history(db, skip=skip, limit=limit)
        
        # FIX: Explicitly map the joined result (AnalysisHistory object, incident_id string)
        formatted_history = []
        for row in raw_history:
            analysis_obj = row[0]  # The AnalysisHistory model instance
            inc_id_str = row[1]    # The incident_id string from the join
            
            formatted_history.append({
                "incident_id": inc_id_str,
                "threat_level": analysis_obj.threat_level,
                "confidence_score": analysis_obj.confidence_score,
                "model_name": analysis_obj.model_name,
                "created_at": analysis_obj.created_at,
                "ai_response": analysis_obj.ai_response
            })
        return formatted_history
    except Exception as e:
        logger.error(f"Error in GET /analysis: {e}")
        return []

@router.post("/chat")
async def chat_analysis(
    request: ChatRequest,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user),
    ai_manager = Depends(get_ai_manager)
):
    """
    Interactive SOC Copilot endpoint. Analyzes an incident based on user prompts
    and underlying alert context using the AIManager's context-aware chat capabilities.
    """
    try:
        # 1. Resolve the Incident (Handles UUID and SID)

        logger.info("=" * 60)
        logger.info(f"REQUEST INCIDENT ID: {request.incident_id}")
        logger.info("=" * 60)

        incident = None

        try:
            inc_uuid = uuid.UUID(request.incident_id)
            incident = db.get(Incident, inc_uuid)
        except ValueError:
            pass

        logger.info(f"Searching by SID: {request.incident_id}")

        if incident is None:
            incident = crud.get_incident_by_sid(db, request.incident_id)
            logger.info(f"Found incident: {incident}")

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail=f"Incident {request.incident_id} not found."
            )

        # 2. Gather Contextual Data for AI Inference
        alerts = crud.get_alerts_by_incident(
            db,
            incident_id=incident.id
        )
        enrichments = crud.get_ioc_enrichments(db)
        report = crud.get_report_by_incident(
            db,
            incident_id=incident.id
        )
        question = request.question.strip().lower()

        greetings = {"hi", "hello", "hey", "good morning", "good afternoon", "good evening"}
        thanks = {"thanks", "thank you", "thx"}
        exit_words = {"bye", "exit", "quit"}

        if question in greetings:
            return {
                "response": "Hello. I am the AI-SOC Enterprise Copilot. Select an incident or ask a question about the current investigation."
            }

        if question in thanks:
            return {
                "response": "You're welcome."
            }

        if question in exit_words:
            return {
                "response": "Investigation session ended."
            }

        if question in {"your name", "who are you"}:
            return {
                "response": "I am AI-SOC Enterprise Copilot."
            }
        # 3. Execute High-Context AI Inference
        ai_result = ai_manager.chat_with_context(
            incident=incident,
            alerts=alerts,
            enrichments=enrichments,
            report=report,
            question=request.question,
            history=request.history
        )

        ai_response = ai_result["text"]
        analysis = ai_result["analysis"]

        # 4. Preserve the Analysis Log (Fire and forget, fallback safely)
        try:
            model_name = "llama3.2:3b"
            if hasattr(ai_manager, "client") and hasattr(ai_manager.client, "model"):
                model_name = ai_manager.client.model

            crud.create_analysis_history(
                db=db,
                incident_id=incident.id,
                model_name=model_name,
                raw_prompt=request.question,
                ai_response=ai_response,
                threat_level="Contextual Query",
                confidence_score="N/A"
            )
            report_number = f"REP-{incident.incident_id}"

            report_incident = build_report_incident(incident)
            report_iocs = build_report_iocs(enrichments)
            context = ReportContext(
                incident=report_incident,
                analysis=analysis,
                enrichments=report_iocs,
                report_number=report_number
            )

            manager = ReportManager()

            paths = manager.generate_all(context)

            existing = crud.get_report_by_incident(
                db,
                incident_id=incident.id
            )
            logger.info(f"Incident UUID   : {incident.id}")
            logger.info(f"Incident SID    : {incident.incident_id}")
            logger.info(f"Existing report : {existing}")

            if existing:
                crud.update_report(
                    db=db,
                    report=existing,
                    md_path=paths["md_path"],
                    pdf_path=paths["pdf_path"],
                    json_path=paths["json_path"]
             )
            else:
                crud.create_report(
                    db=db,
                    incident_id=incident.id,
                    report_number=report_number,
                    md_path=paths["md_path"],
                    pdf_path=paths["pdf_path"],
                    json_path=paths["json_path"]
            )
        except Exception as log_error:
            logger.warning(f"Failed to record analysis history: {log_error}")

        # 5. Return strictly mapped JSON to align with dashboard API handler
        return {"response": ai_response}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error executing AI Chat Copilot: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=500, 
            detail="The AI engine failed to process the chat request."
        )

