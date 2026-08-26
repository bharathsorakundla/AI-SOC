# backend/api/db_models.py
import uuid
from datetime import datetime
from typing import List, Optional
from sqlalchemy import String, Integer, DateTime, ForeignKey, Text, JSON, UUID, func
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.api.database import Base

class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID, primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(UUID, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    agent_name: Mapped[str] = mapped_column(String(100))
    severity: Mapped[int] = mapped_column(Integer)
    start_time: Mapped[datetime] = mapped_column(DateTime)
    end_time: Mapped[datetime] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    # Relationships
    alerts: Mapped[List["Alert"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    analysis_entries: Mapped[List["AnalysisHistory"]] = relationship(back_populates="incident")
    report: Mapped[Optional["Report"]] = relationship(back_populates="incident", uselist=False)

class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(UUID, primary_key=True, default=uuid.uuid4)
    wazuh_id: Mapped[str] = mapped_column(String(50), index=True)
    rule_id: Mapped[str] = mapped_column(String(20))
    description: Mapped[str] = mapped_column(String(255))
    severity: Mapped[int] = mapped_column(Integer)
    
    agent_name: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )

    timestamp: Mapped[datetime] = mapped_column(DateTime)

    mitre_ids: Mapped[Optional[list]] = mapped_column(
        JSON,
        nullable=True
    )

    mitre_tactics: Mapped[Optional[list]] = mapped_column(
        JSON,
        nullable=True
    )

    mitre_techniques: Mapped[Optional[list]] = mapped_column(
        JSON,
        nullable=True
    )

    ioc_ips: Mapped[Optional[list]] = mapped_column(
        JSON,
        nullable=True
    )

    raw_event: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE")
    )
    
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    # Relationships
    incident: Mapped["Incident"] = relationship(back_populates="alerts")

class IOCEnrichment(Base):
    __tablename__ = "ioc_enrichment"

    id: Mapped[uuid.UUID] = mapped_column(UUID, primary_key=True, default=uuid.uuid4)
    ip: Mapped[str] = mapped_column(String(45), unique=True, index=True)
    risk_level: Mapped[str] = mapped_column(String(20)) # Low, Medium, High
    
    # Intelligence Data (Stores full JSON from providers)
    geo_data: Mapped[dict] = mapped_column(JSON, nullable=True)
    vt_data: Mapped[dict] = mapped_column(JSON, nullable=True)
    abuse_data: Mapped[dict] = mapped_column(JSON, nullable=True)
    
    last_updated: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())

class AnalysisHistory(Base):
    __tablename__ = "analysis_history"

    id: Mapped[uuid.UUID] = mapped_column(UUID, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"))
    
    model_name: Mapped[str] = mapped_column(String(50))
    raw_prompt: Mapped[str] = mapped_column(Text)
    ai_response: Mapped[str] = mapped_column(Text)
    
    threat_level: Mapped[str] = mapped_column(String(20))
    confidence_score: Mapped[str] = mapped_column(String(10))
    
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    # Relationships
    incident: Mapped["Incident"] = relationship(back_populates="analysis_entries")

class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(UUID, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), unique=True)
    
    report_number: Mapped[str] = mapped_column(String(50), unique=True)
    md_path: Mapped[Optional[str]] = mapped_column(String(255))
    pdf_path: Mapped[Optional[str]] = mapped_column(String(255))
    json_path: Mapped[Optional[str]] = mapped_column(String(255))
    
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    # Relationships
    incident: Mapped["Incident"] = relationship(back_populates="report")

