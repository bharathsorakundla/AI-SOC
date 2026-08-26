import os
import logging
import uuid
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from sqlalchemy import select

from backend.api.session import get_db
from backend.api.db_models import Report
from backend.api import crud, schemas

router = APIRouter(prefix="/reports", tags=["Reports"])
logger = logging.getLogger(__name__)

@router.get("", response_model=list[schemas.Report])
def read_reports(skip: int = 0, limit: int = 50, db: Session = Depends(get_db)):
    stmt = select(Report).offset(skip).limit(limit).order_by(Report.created_at.desc())
    return list(db.execute(stmt).scalars().all())

@router.get("/download/{report_id}/{format}")
def download_report(report_id: uuid.UUID, format: str, db: Session = Depends(get_db)):
    """Streams the physical file back to the client."""
    report = db.get(Report, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report record not found")
    
    path_map = {
        "pdf": report.pdf_path,
        "md": report.md_path,
        "json": report.json_path
    }
    
    file_path = path_map.get(format.lower())
    if not file_path or not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail=f"File {format} not found on server")

    return FileResponse(
        path=file_path, 
        filename=os.path.basename(file_path),
        media_type='application/octet-stream'
    )
