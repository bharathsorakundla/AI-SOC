# backend/api/routes/alerts.py
from backend.pipeline import process_alerts
import logging
import uuid
from typing import List, Dict, Any
from backend.api.mitre_mapping import MITRE_RULE_MAP
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.api.session import get_db
from backend.api import crud, schemas


router = APIRouter()
logger = logging.getLogger(__name__)


# ------------------------------------------------------------------
# GET ENDPOINTS
# ------------------------------------------------------------------

@router.get("", response_model=List[schemas.Alert])
def read_alerts(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    try:

        alerts = crud.get_alerts(
            db,
            skip=skip,
            limit=limit,
        )

        response = []

        for alert in alerts:
            data = schemas.Alert.model_validate(alert).model_dump()

            # Add readable incident SID
            if alert.incident:
                data["incident_sid"] = alert.incident.incident_id
            else:
                data["incident_sid"] = None


            # --------------------------------------------------------------
            # MITRE ATT&CK
            # Prefer MITRE metadata stored from the original Wazuh alert.
            # Use MITRE_RULE_MAP only as a legacy fallback.
            # --------------------------------------------------------------

            stored_mitre_ids = data.get("mitre_ids") or []
            stored_mitre_techniques = data.get("mitre_techniques") or []
            stored_mitre_tactics = data.get("mitre_tactics") or []

            if (
                stored_mitre_ids
                or stored_mitre_techniques
                or stored_mitre_tactics
            ):
                # Authoritative MITRE data from Wazuh
                data["mitre_ids"] = stored_mitre_ids
                data["mitre_techniques"] = stored_mitre_techniques
                data["mitre_tactics"] = stored_mitre_tactics

            else:
                # Legacy fallback for alerts without stored MITRE metadata
                mapping = MITRE_RULE_MAP.get(
                    str(alert.rule_id),
                    {}
                )

                data["mitre_ids"] = mapping.get(
                    "mitre_ids",
                    []
                )

                data["mitre_techniques"] = mapping.get(
                    "mitre_techniques",
                    []
                )

                data["mitre_tactics"] = mapping.get(
                    "mitre_tactics",
                    []
                )

            response.append(data)

        return response

    except Exception as e:

        logger.exception(e)

        raise HTTPException(
            status_code=500,
            detail="Internal Server Error"
        )

@router.get("/{id}", response_model=schemas.Alert)
def read_alert(
    id: uuid.UUID,
    db: Session = Depends(get_db),
):
    """Retrieve one alert."""
    db_alert = crud.get_alert(db, id)

    if not db_alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    return db_alert


# ------------------------------------------------------------------
# PROCESS PIPELINE
# ------------------------------------------------------------------

@router.post(
    "/process",
    status_code=status.HTTP_201_CREATED,
    tags=["SOC Operations"],
)
async def process_raw_alerts(
    raw_alerts: List[Dict[str, Any]],
):
    """
    Ingest raw Wazuh alerts and execute the centralized SOC pipeline.
    """

    if not raw_alerts:
        raise HTTPException(
            status_code=400,
            detail="Empty alert list provided",
        )

    try:
        results = process_alerts(raw_alerts)

        return {
            "summary": {
                "alerts_received": len(raw_alerts),
                "incidents_processed": len(results),
            },
            "incidents": results,
        }

    except Exception as e:
        logger.exception("SOC PIPELINE FAILED")

        raise HTTPException(
            status_code=500,
            detail=f"SOC Pipeline Error: {str(e)}",
        )

