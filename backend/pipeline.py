from dataclasses import asdict
import logging
from typing import Dict, Any, List

from sqlalchemy import select

from backend.normalizer import AlertNormalizer
from backend.correlation.engine import CorrelationEngine
from backend.ai.ai_manager import AIManager
from backend.enrichment.manager import EnrichmentManager
from backend.reporting.report_manager import ReportManager
from backend.reporting.models import ReportContext

from backend.api.db_models import Alert
from backend.api.crud import (
    create_incident,
    create_alert,
    create_analysis_history,
    upsert_ioc_enrichment,
    create_report,
    update_report,
    get_report_by_incident,
    get_incident_by_sid,
)
from backend.api.session import SessionLocal

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

normalizer = AlertNormalizer()
correlation_engine = CorrelationEngine()
ai_manager = AIManager()
enrichment_manager = EnrichmentManager()
report_manager = ReportManager()

AI_MIN_SEVERITY = 6  # Runs Ollama on severity 6+ (e.g., 92029 PowerShell, 533 netstat, 12 AppCompat)
NOISY_RULE_IDS = {"5501", "5502", "5715"}  # Routine PAM / single SSH success


def should_run_ai(incident) -> bool:
    if incident.severity >= AI_MIN_SEVERITY:
        return True
    signal_alerts = [
        a for a in incident.alerts
        if str(a.rule.id) not in NOISY_RULE_IDS
    ]
    return len(signal_alerts) >= 3


def get_alert_by_wazuh_id(db, wazuh_id: str) -> Alert | None:
    result = db.execute(select(Alert).where(Alert.wazuh_id == wazuh_id))
    return result.scalars().first()


def process_alerts(raw_alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not raw_alerts:
        logger.warning("No alerts received for processing.")
        return []

    logger.info(
        "Starting pipeline processing for %d alert(s).",
        len(raw_alerts),
    )

    db = SessionLocal()
    results = []

    try:
        logger.info("Stage: Normalization")
        normalized_alerts = [
            normalizer.normalize(alert)
            for alert in raw_alerts
        ]
        logger.info("Normalization completed")

        logger.info("Stage: Correlation")
        incidents = correlation_engine.group_alerts(normalized_alerts)
        logger.info("Correlation completed")

        for incident in incidents:
            logger.info("Stage: Incident Lookup")
            db_incident = get_incident_by_sid(db, incident.incident_id)

            if not db_incident:
                db_incident = create_incident(
                    db=db,
                    incident_id=incident.incident_id,
                    agent_name=incident.agent_name,
                    severity=incident.severity,
                    start_time=incident.start_time,
                    end_time=incident.end_time,
                )
                logger.info("Incident persisted")
            else:
                logger.info(
                    "Incident %s already exists.",
                    incident.incident_id,
                )

            logger.info("Stage: Alert Insert")
            for alert in incident.alerts:
                existing_alert = get_alert_by_wazuh_id(db, alert.alert_id)
                if not existing_alert:
                    create_alert(
                        db=db,
                        wazuh_id=alert.alert_id,
                        rule_id=alert.rule.id,
                        description=alert.rule.description,
                        severity=alert.rule.level,
                        incident_id=db_incident.id,
                        agent_name=incident.agent_name,
                        timestamp=alert.event.timestamp,
                        mitre_ids=alert.mitre.ids,
                        mitre_tactics=alert.mitre.tactic,
                        mitre_techniques=alert.mitre.technique,
                        ioc_ips=alert.iocs.ips,
                        raw_event=alert.raw_event,
                    )
            logger.info("Alerts persisted")

            logger.info("Stage: IOC Enrichment")
            enrichments = []
            if hasattr(incident, "ioc_summary") and hasattr(incident.ioc_summary, "ips"):
                unique_ips = set(incident.ioc_summary.ips)

                for ip in unique_ips:
                    try:
                        enrichment = enrichment_manager.enrich_ip(ip)
                        enrichments.append(enrichment)

                        upsert_ioc_enrichment(
                            db=db,
                            ip=ip,
                            risk_level=enrichment.risk_level,
                            geo_data=asdict(enrichment.geo),
                            vt_data=asdict(enrichment.vt),
                            abuse_data=asdict(enrichment.abuse),
                        )
                    except Exception:
                        logger.exception("IOC enrichment failed for IP %s", ip)
            logger.info(
                "IOC enrichment completed. %d IOC(s) enriched.",
                len(enrichments),
            )

            logger.info("Stage: AI Analysis")
            analysis = None
            raw_response = ""
            prompt = ""

            if not should_run_ai(incident):
                logger.info(
                    "Skipping AI analysis for low-signal incident %s (severity=%s, alerts=%d).",
                    incident.incident_id,
                    incident.severity,
                    len(incident.alerts),
                )
            else:
                try:
                    analysis, raw_response, prompt = ai_manager.analyze_incident(
                        incident,
                        enrichments,
                    )

                    if analysis is not None:
                        create_analysis_history(
                            db=db,
                            incident_id=db_incident.id,
                            model_name=ai_manager.client.model,
                            raw_prompt=prompt,
                            ai_response=raw_response,
                            threat_level=analysis.threat_level,
                            confidence_score=str(analysis.confidence_score),
                        )
                        logger.info("AI analysis completed successfully.")
                    else:
                        logger.warning(
                            "AI returned no analysis for incident %s",
                            incident.incident_id,
                        )
                except Exception:
                    logger.exception("AI analysis failed")
                    analysis = None
                    raw_response = ""
                    prompt = ""

            logger.info("Stage: Report Generation")
            report_paths = {}
            if analysis is not None:
                try:
                    report_number = f"RPT-{incident.incident_id}"

                    context = ReportContext(
                        report_number=report_number,
                        incident=incident,
                        analysis=analysis,
                        enrichments=enrichments,
                    )

                    paths = report_manager.generate_all(context)
                    md_path = paths["md_path"]
                    pdf_path = paths["pdf_path"]
                    json_path = paths["json_path"]
                    report_paths = paths

                    existing_report = get_report_by_incident(db, db_incident.id)
                    if existing_report:
                        update_report(
                            db=db,
                            report=existing_report,
                            md_path=md_path,
                            pdf_path=pdf_path,
                            json_path=json_path,
                        )
                    else:
                        create_report(
                            db=db,
                            incident_id=db_incident.id,
                            report_number=report_number,
                            md_path=md_path,
                            pdf_path=pdf_path,
                            json_path=json_path,
                        )
                    logger.info(
                        "Reports generated for incident %s",
                        incident.incident_id,
                    )
                except Exception:
                    logger.exception("Report generation failed")
            else:
                logger.info(
                    "Skipping report generation for incident %s (no AI analysis).",
                    incident.incident_id,
                )

            results.append({
                "incident_id": incident.incident_id,
                "agent_name": incident.agent_name,
                "severity": incident.severity,
                "alerts_count": len(incident.alerts),
                "ioc_count": len(enrichments),
                "threat_level": analysis.threat_level if analysis else None,
                "confidence_score": (
                    analysis.confidence_score if analysis else None
                ),
                "report_paths": report_paths,
            })

        db.commit()
        logger.info("Database transaction committed successfully.")
        return results

    except Exception:
        logger.exception("Pipeline processing failed. Rolling back transaction.")
        db.rollback()
        raise

    finally:
        db.close()