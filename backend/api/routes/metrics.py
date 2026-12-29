import logging

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.api.database import get_db
from backend.api.db_models import (
    Alert,
    Incident,
    AnalysisHistory,
    Report,
)

router = APIRouter(tags=["Metrics"])

logger = logging.getLogger("backend.api.metrics")


@router.get("")
def get_metrics(db: Session = Depends(get_db)):
    """
    Return high-level AI-SOC application metrics.

    Metrics are calculated directly from the existing database.
    """

    try:
        # ---------------------------------------------------------
        # Total counts
        # ---------------------------------------------------------

        total_alerts = (
            db.query(func.count(Alert.id))
            .scalar()
            or 0
        )

        total_incidents = (
            db.query(func.count(Incident.id))
            .scalar()
            or 0
        )

        total_analyses = (
            db.query(func.count(AnalysisHistory.id))
            .scalar()
            or 0
        )

        total_reports = (
            db.query(func.count(Report.id))
            .scalar()
            or 0
        )

        # ---------------------------------------------------------
        # Alert severity counts
        #
        # Wazuh levels:
        # 0-3   = informational
        # 4-7   = low
        # 8-11  = medium
        # 12-14 = high
        # 15+   = critical
        # ---------------------------------------------------------

        info_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity >= 0)
            .filter(Alert.severity < 4)
            .scalar()
            or 0
        )

        low_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity >= 4)
            .filter(Alert.severity < 8)
            .scalar()
            or 0
        )

        medium_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity >= 8)
            .filter(Alert.severity < 12)
            .scalar()
            or 0
        )

        high_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity >= 12)
            .filter(Alert.severity < 15)
            .scalar()
            or 0
        )

        critical_alerts = (
            db.query(func.count(Alert.id))
            .filter(Alert.severity >= 15)
            .scalar()
            or 0
        )

        # ---------------------------------------------------------
        # Response
        # ---------------------------------------------------------

        return {
            "alerts": total_alerts,
            "incidents": total_incidents,
            "analyses": total_analyses,
            "reports": total_reports,

            "severity": {
                "info": info_alerts,
                "low": low_alerts,
                "medium": medium_alerts,
                "high": high_alerts,
                "critical": critical_alerts,
            },
        }

    except Exception as e:
        logger.exception(
            "Failed to calculate application metrics"
        )

        return {
            "alerts": 0,
            "incidents": 0,
            "analyses": 0,
            "reports": 0,

            "severity": {
                "info": 0,
                "low": 0,
                "medium": 0,
                "high": 0,
                "critical": 0,
            },

            "error": str(e),
        }