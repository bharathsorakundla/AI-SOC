# backend/api/schemas.py
import uuid
from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, ConfigDict, Field

# --- Authentication Schemas ---
class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

class UserRead(BaseModel):
    id: uuid.UUID
    username: str
    role: str
    model_config = ConfigDict(from_attributes=True)

# --- Alert Schemas ---
class AlertBase(BaseModel):
    wazuh_id: str
    rule_id: str
    description: str
    severity: int
    agent_name: Optional[str] = None

class Alert(AlertBase):
    id: uuid.UUID

    # Database UUID
    incident_id: uuid.UUID

    # Human-readable incident ID
    incident_sid: Optional[str] = None

    created_at: datetime

    mitre_ids: List[str] = []
    mitre_techniques: List[str] = []
    mitre_tactics: List[str] = []

    model_config = ConfigDict(from_attributes=True)
# --- Incident Schemas ---
class IncidentBase(BaseModel):
    incident_id: str
    agent_name: str
    severity: int
    start_time: datetime
    end_time: datetime

class IncidentCreate(IncidentBase):
    pass

class IncidentUpdate(BaseModel):
    agent_name: Optional[str] = None
    severity: Optional[int] = None
    end_time: Optional[datetime] = None

class Incident(IncidentBase):
    id: uuid.UUID
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)

# --- Analysis History Schemas ---
class AnalysisBase(BaseModel):
    model_name: str
    raw_prompt: str
    ai_response: str
    threat_level: str
    confidence_score: str

class AnalysisCreate(AnalysisBase):
    incident_id: uuid.UUID

class AnalysisHistory(AnalysisBase):
    id: uuid.UUID
    incident_id: uuid.UUID
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)

class AnalysisHistoryResponse(BaseModel):
    """Flattened schema for Dashboard compatibility."""
    incident_id: str  # Human readable string ID (e.g. INC-2024-001)
    threat_level: str
    confidence_score: str
    model_name: str
    created_at: datetime
    ai_response: str
    model_config = ConfigDict(from_attributes=True)

# --- Report Schemas ---
class ReportBase(BaseModel):
    report_number: str
    md_path: Optional[str] = None
    pdf_path: Optional[str] = None
    json_path: Optional[str] = None

class Report(ReportBase):
    id: uuid.UUID
    incident_id: uuid.UUID
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)
