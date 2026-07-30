# v2/reporting/report_manager.py

import logging
from pathlib import Path

from v2.reporting.models import ReportContext
from v2.reporting.markdown_report import MarkdownReportGenerator
from v2.reporting.json_report import JSONReportGenerator
from v2.reporting.pdf_report import PDFReportGenerator

logger = logging.getLogger(__name__)


class ReportManager:
    """Generate Markdown, PDF and JSON reports."""

    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir).resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_all(self, context: ReportContext) -> dict:
        prefix = f"incident_{context.incident.incident_id}"

        md_file = self.output_dir / f"{prefix}.md"
        pdf_file = self.output_dir / f"{prefix}.pdf"
        json_file = self.output_dir / f"{prefix}.json"

        MarkdownReportGenerator.generate(context, str(md_file))
        PDFReportGenerator.generate(context, str(pdf_file))
        JSONReportGenerator.generate(context, str(json_file))

        logger.info("Reports generated successfully.")

        return {
            "md_path": str(md_file.resolve()),
            "pdf_path": str(pdf_file.resolve()),
            "json_path": str(json_file.resolve())
        }