# backend/api/routes/analysis.py

import logging
import uuid

from typing import List, Dict

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.reporting.adapter import build_report_incident
from backend.reporting.ioc_adapter import build_report_iocs
from backend.reporting.models import ReportContext
from backend.reporting.report_manager import ReportManager

from backend.api.session import get_db
from backend.api import crud, schemas
from backend.api.auth import get_current_user
from backend.api.dependencies import get_ai_manager
from backend.api.db_models import Incident


logger = logging.getLogger("backend.api.analysis")

router = APIRouter(tags=["AI Analysis"])


# =============================================================================
# CHAT REQUEST
# =============================================================================

class ChatRequest(BaseModel):
    """Schema matching the frontend Copilot payload."""

    incident_id: str
    question: str
    history: List[Dict[str, str]] = Field(default_factory=list)


# =============================================================================
# ANALYSIS HISTORY
# =============================================================================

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
    """
    Retrieve historical AI SOC analyses.
    """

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
        logger.error(
            f"Error in GET /analysis: {e}",
            exc_info=True,
        )

        return []


# =============================================================================
# SOC COPILOT CHAT
# =============================================================================

@router.post("/chat")
async def chat_analysis(
    request: ChatRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
    ai_manager=Depends(get_ai_manager),
):
    """
    Interactive SOC Copilot endpoint.

    The selected incident is resolved first. All subsequent alert,
    IOC and report context is restricted to that incident wherever
    incident-specific data is available.
    """

    try:

        # =====================================================================
        # 1. RESOLVE INCIDENT
        # =====================================================================

        logger.info("=" * 60)
        logger.info(
            f"REQUEST INCIDENT ID: {request.incident_id}"
        )
        logger.info("=" * 60)

        incident = None

        # ---------------------------------------------------------------------
        # Try database UUID first
        # ---------------------------------------------------------------------

        try:
            inc_uuid = uuid.UUID(request.incident_id)

            incident = db.get(
                Incident,
                inc_uuid,
            )

        except ValueError:
            pass

        # ---------------------------------------------------------------------
        # If UUID lookup failed, search by human-readable incident ID
        # ---------------------------------------------------------------------

        if incident is None:

            logger.info(
                f"Searching by SID: {request.incident_id}"
            )

            incident = crud.get_incident_by_sid(
                db,
                request.incident_id,
            )

        if incident is None:

            raise HTTPException(
                status_code=404,
                detail=(
                    f"Incident {request.incident_id} "
                    f"not found."
                ),
            )

        logger.info(
            f"Resolved incident UUID: {incident.id}"
        )

        logger.info(
            f"Resolved incident SID: {incident.incident_id}"
        )

        # =====================================================================
        # 2. GET ALERTS BELONGING TO THIS INCIDENT
        # =====================================================================

        alerts = crud.get_alerts_by_incident(
            db,
            incident_id=incident.id,
        )

        # =====================================================================
        # 3. BUILD INCIDENT-SPECIFIC IOC LIST
        # =====================================================================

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

            enrichment = crud.get_ioc_enrichment(
                db,
                ip,
            )

            if enrichment:
                incident_enrichments.append(
                    enrichment
                )

        logger.info(
            f"Incident alerts: {len(alerts)}"
        )

        logger.info(
            f"Incident IOC IPs: {incident_ioc_ips}"
        )

        logger.info(
            f"Incident enrichments: "
            f"{len(incident_enrichments)}"
        )

        # =====================================================================
        # 4. GET EXISTING REPORT FOR THIS INCIDENT
        # =====================================================================

        report = crud.get_report_by_incident(
            db,
            incident_id=incident.id,
        )

        # =====================================================================
        # 5. HANDLE SIMPLE CONVERSATIONAL COMMANDS
        # =====================================================================

        question = request.question.strip().lower()

        greetings = {
            "hi",
            "hello",
            "hey",
            "good morning",
            "good afternoon",
            "good evening",
        }

        thanks = {
            "thanks",
            "thank you",
            "thx",
        }

        exit_words = {
            "bye",
            "exit",
            "quit",
        }

        if question in greetings:

            return {
                "response": (
                    "Hello. I am the AI-SOC Enterprise Copilot. "
                    "Select an incident or ask a question "
                    "about the current investigation."
                )
            }

        if question in thanks:

            return {
                "response": "You're welcome."
            }

        if question in exit_words:

            return {
                "response": (
                    "Investigation session ended."
                )
            }

        if question in {
            "your name",
            "who are you",
        }:

            return {
                "response": (
                    "I am AI-SOC Enterprise Copilot."
                )
            }

        # =====================================================================
        # 6. AI INFERENCE
        # =====================================================================

        ai_result = ai_manager.chat_with_context(
            incident=incident,
            alerts=alerts,
            enrichments=incident_enrichments,
            report=report,
            question=request.question,
            history=request.history,
        )

        ai_response = ai_result["text"]
        analysis = ai_result["analysis"]

        # =====================================================================
        # 7. SAVE ANALYSIS + REGENERATE INCIDENT REPORT
        # =====================================================================

        try:

            model_name = "llama3.2:3b"

            if (
                hasattr(ai_manager, "client")
                and hasattr(ai_manager.client, "model")
            ):
                model_name = ai_manager.client.model

            # -----------------------------------------------------------------
            # Save Copilot interaction.
            #
            # IMPORTANT:
            # Store the actual AI assessment returned for this incident
            # instead of "Contextual Query / N/A". This prevents a Copilot
            # interaction from overwriting the incident's real AI assessment
            # in the Incident Manager.
            # -----------------------------------------------------------------

            crud.create_analysis_history(
                db=db,
                incident_id=incident.id,
                model_name=model_name,
                raw_prompt=request.question,
                ai_response=ai_response,
                threat_level=analysis.threat_level,
                confidence_score=analysis.confidence_score,
            )

            # -----------------------------------------------------------------
            # Build report using ONLY this incident
            # -----------------------------------------------------------------

            report_number = (
                f"REP-{incident.incident_id}"
            )

            report_incident = build_report_incident(
                incident
            )

            report_iocs = build_report_iocs(
                incident_enrichments
            )

            context = ReportContext(
                incident=report_incident,
                analysis=analysis,
                enrichments=report_iocs,
                report_number=report_number,
            )

            manager = ReportManager()

            paths = manager.generate_all(
                context
            )

            # -----------------------------------------------------------------
            # Update existing report or create a new one
            # -----------------------------------------------------------------

            existing = crud.get_report_by_incident(
                db,
                incident_id=incident.id,
            )

            logger.info(
                f"Incident UUID   : {incident.id}"
            )

            logger.info(
                f"Incident SID    : {incident.incident_id}"
            )

            logger.info(
                f"Existing report : {existing}"
            )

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

            # -----------------------------------------------------------------
            # Commit all changes made during this request
            # -----------------------------------------------------------------

            db.commit()

        except Exception as log_error:

            db.rollback()

            logger.warning(
                "Failed to record analysis/report: "
                f"{log_error}",
                exc_info=True,
            )

        # =====================================================================
        # 8. RETURN RESPONSE
        # =====================================================================

        return {
            "response": ai_response
        }

    except HTTPException:
        raise

    except Exception as e:

        logger.error(
            "Error executing AI Chat Copilot: "
            f"{str(e)}",
            exc_info=True,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "The AI engine failed to "
                "process the chat request."
            ),
        )