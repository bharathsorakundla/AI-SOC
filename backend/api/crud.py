# backend/api/crud.py
from dataclasses import asdict, is_dataclass
from datetime import datetime
import logging
from typing import List, Optional
import uuid

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

from backend.api.db_models import (
    Alert,
    AnalysisHistory,
    Incident,
    IOCEnrichment,
    Report,
    User,
)

logger = logging.getLogger("backend.api.crud")


def get_alerts(db: Session, skip: int = 0, limit: int = 100) -> List[Alert]:
    return list(
        db.execute(
            select(Alert)
            .options(joinedload(Alert.incident))
            .offset(skip)
            .limit(limit)
            .order_by(Alert.created_at.desc())
        )
        .scalars()
        .all()
    )


def get_alert(db: Session, alert_id: uuid.UUID) -> Optional[Alert]:
    return db.get(Alert, alert_id)


def get_alerts_by_incident(db: Session, incident_id: uuid.UUID) -> List[Alert]:
    return list(
        db.execute(select(Alert).filter_by(incident_id=incident_id)).scalars().all()
    )


def get_user_by_username(db: Session, username: str) -> Optional[User]:
    return db.execute(select(User).filter_by(username=username)).scalar_one_or_none()


def create_user(
    db: Session,
    username: str,
    hashed_password: str,
    role: str = "analyst",
) -> User:
    try:
        db_user = User(
            username=username,
            hashed_password=hashed_password,
            role=role,
        )
        db.add(db_user)
        db.flush()
        db.refresh(db_user)
        return db_user
    except SQLAlchemyError:
        db.rollback()
        raise


def get_incident(db: Session, incident_id: uuid.UUID) -> Optional[Incident]:
    return db.get(Incident, incident_id)


def get_incident_by_sid(db: Session, incident_id: str) -> Optional[Incident]:
    return (
        db.execute(select(Incident).filter_by(incident_id=incident_id))
        .scalar_one_or_none()
    )


def get_incidents(db: Session, skip: int = 0, limit: int = 100) -> List[Incident]:
    return list(
        db.execute(
            select(Incident)
            .offset(skip)
            .limit(limit)
            .order_by(Incident.created_at.desc())
        )
        .scalars()
        .all()
    )


def create_incident(
    db: Session,
    incident_id: str,
    agent_name: str,
    severity: int,
    start_time: datetime,
    end_time: datetime,
) -> Incident:
    db_inc = Incident(
        incident_id=incident_id,
        agent_name=agent_name,
        severity=severity,
        start_time=start_time,
        end_time=end_time,
    )
    db.add(db_inc)
    db.flush()
    db.refresh(db_inc)
    return db_inc


def create_alert(
    db: Session,
    wazuh_id: str,
    rule_id: str,
    description: str,
    severity: int,
    incident_id: uuid.UUID,
    agent_name: str,
    timestamp: datetime,
    mitre_ids: list,
    mitre_tactics: list,
    mitre_techniques: list,
    ioc_ips: list,
    raw_event: str,
) -> Alert:
    db_alert = Alert(
        wazuh_id=wazuh_id,
        rule_id=rule_id,
        description=description,
        severity=severity,
        incident_id=incident_id,
        agent_name=agent_name,
        timestamp=timestamp,
        mitre_ids=mitre_ids,
        mitre_tactics=mitre_tactics,
        mitre_techniques=mitre_techniques,
        ioc_ips=ioc_ips,
        raw_event=raw_event,
    )
    db.add(db_alert)
    db.flush()
    db.refresh(db_alert)
    return db_alert


def get_analysis_history(db: Session, skip: int = 0, limit: int = 100):
    stmt = (
        select(AnalysisHistory, Incident.incident_id)
        .join(Incident)
        .offset(skip)
        .limit(limit)
        .order_by(AnalysisHistory.created_at.desc())
    )
    return db.execute(stmt).all()


def create_analysis_history(
    db: Session,
    incident_id: uuid.UUID,
    model_name: str,
    raw_prompt: str,
    ai_response: str,
    threat_level: str,
    confidence_score: str,
) -> AnalysisHistory:
    db_an = AnalysisHistory(
        incident_id=incident_id,
        model_name=model_name,
        raw_prompt=raw_prompt,
        ai_response=ai_response,
        threat_level=threat_level,
        confidence_score=confidence_score,
    )
    db.add(db_an)
    db.flush()
    db.refresh(db_an)
    return db_an


def get_ioc_enrichment(db: Session, ip: str) -> Optional[IOCEnrichment]:
    return db.execute(select(IOCEnrichment).filter_by(ip=ip)).scalar_one_or_none()


def get_ioc_enrichments(db: Session) -> List[IOCEnrichment]:
    return list(
        db.execute(select(IOCEnrichment).order_by(IOCEnrichment.last_updated.desc()))
        .scalars()
        .all()
    )


def upsert_ioc_enrichment(
    db: Session,
    ip: str,
    risk_level: str,
    geo_data,
    vt_data,
    abuse_data,
) -> IOCEnrichment:
    if is_dataclass(geo_data):
        geo_data = asdict(geo_data)
    if is_dataclass(vt_data):
        vt_data = asdict(vt_data)
    if is_dataclass(abuse_data):
        abuse_data = asdict(abuse_data)

    logger.debug("IOC enrichment normalized for %s", ip)

    db_ioc = get_ioc_enrichment(db, ip)
    if db_ioc:
        db_ioc.risk_level = risk_level
        db_ioc.geo_data = geo_data
        db_ioc.vt_data = vt_data
        db_ioc.abuse_data = abuse_data
    else:
        db_ioc = IOCEnrichment(
            ip=ip,
            risk_level=risk_level,
            geo_data=geo_data,
            vt_data=vt_data,
            abuse_data=abuse_data,
        )
        db.add(db_ioc)

    db.flush()
    db.refresh(db_ioc)
    return db_ioc


def create_report(
    db: Session,
    incident_id: uuid.UUID,
    report_number: str,
    md_path: str = None,
    pdf_path: str = None,
    json_path: str = None,
) -> Report:
    db_rep = Report(
        incident_id=incident_id,
        report_number=report_number,
        md_path=md_path,
        pdf_path=pdf_path,
        json_path=json_path,
    )
    db.add(db_rep)
    db.flush()
    db.refresh(db_rep)
    return db_rep


def get_report_by_incident(db: Session, incident_id: uuid.UUID) -> Optional[Report]:
    return (
        db.execute(select(Report).filter_by(incident_id=incident_id))
        .scalar_one_or_none()
    )


def get_reports(db: Session):
    return list(
        db.execute(select(Report).order_by(Report.created_at.desc())).scalars().all()
    )


def update_report(
    db: Session,
    report: Report,
    md_path: str = None,
    pdf_path: str = None,
    json_path: str = None,
) -> Report:
    """Update an existing report record with newly generated file paths."""
    report.md_path = md_path
    report.pdf_path = pdf_path
    report.json_path = json_path

    db.flush()
    db.refresh(report)
    return report