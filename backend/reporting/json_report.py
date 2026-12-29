# v2/reporting/json_report.py

import json
import dataclasses
from datetime import datetime

from backend.reporting.models import ReportContext


class JSONReportGenerator:
    """Generates a machine-readable JSON archive of the incident."""

    @staticmethod
    def generate(context: ReportContext, file_path: str):

        def default_serializer(obj):
            """
            Converts non-standard Python objects into JSON-safe values.
            """

            if isinstance(obj, datetime):
                return obj.isoformat()

            if dataclasses.is_dataclass(obj):
                return dataclasses.asdict(obj)

            return str(obj)

        # ---------------------------------------------------------
        # Build report structure
        # ---------------------------------------------------------

        report_data = {
            "metadata": {
                "report_number": context.report_number,
                "generated_at": datetime.now().isoformat(),
                "version": "2.5",
            },

            "incident": context.incident,

            "ai_analysis": context.analysis,

            "intelligence": context.enrichments,
        }

        # ---------------------------------------------------------
        # Write JSON archive
        # ---------------------------------------------------------

        with open(file_path, "w", encoding="utf-8") as f:

            json.dump(
                report_data,
                f,
                indent=4,
                ensure_ascii=False,
                default=default_serializer,
            )