import logging
from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import select
from backend.api.session import get_db
from backend.api.db_models import IOCEnrichment
from backend.api.auth import get_current_user
from pydantic import BaseModel
from dataclasses import asdict

from backend.enrichment import EnrichmentManager
from backend.api import crud

router = APIRouter(prefix="/ioc", tags=["Threat Intelligence"])
logger = logging.getLogger(__name__)

@router.get("")
def read_iocs(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    """Retrieve all cached IOC enrichment data."""
    try:
        stmt = select(IOCEnrichment).order_by(IOCEnrichment.last_updated.desc())
        return list(db.execute(stmt).scalars().all())
    except Exception as e:
        logger.error(f"Error fetching IOCs: {e}")
        raise HTTPException(status_code=500, detail="Internal Server Error")



class IOCRequest(BaseModel):
    ip: str


@router.post("/enrich")
def enrich_ioc(
    request: IOCRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """
    Enrich an IP address using VirusTotal, AbuseIPDB and GeoIP,
    then store the result in SQLite.
    """

    try:
        manager = EnrichmentManager()

        result = manager.enrich_ip(request.ip)

        crud.upsert_ioc_enrichment(
            db=db,
            ip=result.ip,
            risk_level=result.risk_level,
            geo_data=asdict(result.geo),
            vt_data=asdict(result.vt),
            abuse_data=asdict(result.abuse),
        )

        return {
            "status": "success",
            "message": "IOC enriched successfully",
            "ioc": result,
        }

    except Exception as e:
        logger.exception(e)
        raise HTTPException(
            status_code=500,
            detail=str(e)
        )
