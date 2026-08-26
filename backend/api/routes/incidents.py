# backend/api/routes/incidents.py
import logging
import uuid
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.orm import Session

from backend.api.session import get_db
from backend.api import crud, schemas

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/incidents", tags=["Incidents"])

@router.get("", response_model=List[schemas.Incident])
def read_incidents(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    """Retrieve all correlated incidents with pagination."""
    return crud.get_incidents(db, skip=skip, limit=limit)

@router.get("/{id}", response_model=schemas.Incident)
def read_incident(id: uuid.UUID, db: Session = Depends(get_db)):
    """Retrieve a specific incident by its database UUID."""
    db_incident = crud.get_incident(db, id)
    if not db_incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return db_incident

@router.post("", response_model=schemas.Incident, status_code=status.HTTP_201_CREATED)
def create_incident(incident: schemas.IncidentCreate, db: Session = Depends(get_db)):
    """Manually create or persist an incident record."""
    existing = crud.get_incident_by_sid(db, incident.incident_id)
    if existing:
        raise HTTPException(status_code=400, detail="Incident ID already exists")
    return crud.create_incident(db, **incident.model_dump())

@router.patch("/{id}", response_model=schemas.Incident)
def update_incident(id: uuid.UUID, incident_update: schemas.IncidentUpdate, db: Session = Depends(get_db)):
    """Update incident metadata."""
    db_incident = crud.get_incident(db, id)
    if not db_incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    update_data = incident_update.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(db_incident, key, value)
    
    try:
        db.commit()
        db.refresh(db_incident)
        return db_incident
    except Exception as e:
        db.rollback()
        logger.error(f"Update failed: {e}")
        raise HTTPException(status_code=500, detail="Update failed")

@router.delete("/{id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_incident(id: uuid.UUID, db: Session = Depends(get_db)):
    """Remove an incident record from the database."""
    db_incident = crud.get_incident(db, id)
    if not db_incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    try:
        db.delete(db_incident)
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except Exception as e:
        db.rollback()
        logger.error(f"Failed to delete incident {id}: {str(e)}")
        raise HTTPException(status_code=500, detail="Deletion failed")

