# backend/reporting/pdf_report.py

from fpdf import FPDF
from datetime import datetime

from backend.reporting.models import ReportContext


class SOCPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(100, 100, 100)
        self.cell(
            0,
            10,
            "AI-SOC ENTERPRISE INCIDENT REPORT - INTERNAL ONLY",
            0,
            1,
            "R",
        )
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(
            0,
            10,
            (
                f"Page {self.page_no()} | Generated: "
                f"{datetime.now().strftime('%Y-%m-%d %H:%M')}"
            ),
            0,
            0,
            "C",
        )


class PDFReportGenerator:
    """Generates a machine-readable PDF incident report."""

    @staticmethod
    def generate(context: ReportContext, file_path: str):

        pdf = SOCPDF()
        pdf.set_auto_page_break(auto=True, margin=20)
        pdf.add_page()

        # ---------------------------------------------------------
        # Helpers
        # ---------------------------------------------------------

        def safe_text(value, fallback):
            if value is None:
                return fallback

            text = str(value).strip()

            if not text:
                return fallback

            return text

        def add_section(title, body):
            pdf.set_font("Helvetica", "B", 14)
            pdf.set_fill_color(240, 240, 240)
            pdf.cell(
                0,
                10,
                title,
                0,
                1,
                "L",
                fill=True,
            )

            pdf.ln(2)

            pdf.set_font("Helvetica", "", 10)

            pdf.multi_cell(
                0,
                7,
                safe_text(
                    body,
                    "The current logs do not contain that specific detail.",
                ),
            )

            pdf.ln(5)

        # ---------------------------------------------------------
        # Prepare values
        # ---------------------------------------------------------

        incident = context.incident
        analysis = context.analysis

        report_number = safe_text(
            context.report_number,
            incident.incident_id,
        )

        threat_level = safe_text(
            analysis.threat_level,
            "Unknown",
        ).upper()

        confidence = safe_text(
            analysis.confidence_score,
            "N/A",
        )

        mitre_ids = incident.mitre_ids or []

        containment_steps = analysis.containment_steps or []
        remediation_steps = analysis.remediation_steps or []

        # ---------------------------------------------------------
        # Title
        # ---------------------------------------------------------

        pdf.set_font("Helvetica", "B", 22)
        pdf.cell(
            0,
            15,
            "SOC Incident Report",
            0,
            1,
            "L",
        )

        pdf.set_font("Helvetica", "", 10)
        pdf.cell(
            0,
            7,
            f"Report Number: {report_number}",
            0,
            1,
            "L",
        )

        pdf.cell(
            0,
            7,
            f"Incident ID: {incident.incident_id}",
            0,
            1,
            "L",
        )

        pdf.cell(
            0,
            7,
            f"Agent: {safe_text(incident.agent_name, 'Unknown')}",
            0,
            1,
            "L",
        )

        pdf.ln(5)

        # ---------------------------------------------------------
        # Threat information
        # ---------------------------------------------------------

        pdf.set_font("Helvetica", "B", 12)

        pdf.cell(
            0,
            10,
            (
                f"THREAT LEVEL: {threat_level} | "
                f"CONFIDENCE: {confidence}"
            ),
            0,
            1,
            "L",
        )

        pdf.ln(5)

        # ---------------------------------------------------------
        # 1. Executive Summary
        # ---------------------------------------------------------

        add_section(
            "1. Executive Summary",
            analysis.executive_summary,
        )

        # ---------------------------------------------------------
        # 2. Technical Summary
        # ---------------------------------------------------------

        add_section(
            "2. Technical Summary",
            analysis.technical_summary,
        )

        # ---------------------------------------------------------
        # 3. Incident Timeline
        # ---------------------------------------------------------

        pdf.set_font("Helvetica", "B", 14)
        pdf.set_fill_color(240, 240, 240)
        pdf.cell(
            0,
            10,
            "3. Incident Timeline",
            0,
            1,
            "L",
            fill=True,
        )

        pdf.ln(2)

        pdf.set_font("Helvetica", "B", 9)

        # Use smaller columns so descriptions have more room.
        pdf.cell(40, 9, "Timestamp", 1)
        pdf.cell(120, 9, "Description", 1)
        pdf.cell(20, 9, "Severity", 1, 1)

        pdf.set_font("Helvetica", "", 8)

        timeline = incident.timeline or []

        if timeline:

            for event in timeline:

                timestamp = str(event.timestamp)[:19]
                description = safe_text(
                    event.description,
                    "No description available.",
                )
                severity = str(event.severity)

                # Use multi_cell for description so the complete
                # event can wrap instead of being silently truncated.
                x = pdf.get_x()
                y = pdf.get_y()

                pdf.cell(40, 8, timestamp, 1)

                pdf.multi_cell(
                    120,
                    8,
                    description,
                    1,
                    "L",
                )

                new_y = pdf.get_y()

                pdf.set_xy(x + 160, y)

                pdf.cell(
                    20,
                    max(8, new_y - y),
                    severity,
                    1,
                    1,
                    "C",
                )

                pdf.set_y(new_y)

        else:

            pdf.cell(
                180,
                8,
                "No timeline events available in the current incident data.",
                1,
                1,
            )

        pdf.ln(8)

        # ---------------------------------------------------------
        # 4. MITRE ATT&CK Context
        # ---------------------------------------------------------

        pdf.set_font("Helvetica", "B", 14)
        pdf.set_fill_color(240, 240, 240)
        pdf.cell(
            0,
            10,
            "4. MITRE ATT&CK Context",
            0,
            1,
            "L",
            fill=True,
        )

        pdf.ln(2)

        pdf.set_font("Helvetica", "", 10)

        if mitre_ids:
            mitre_text = f"IDs: {', '.join(mitre_ids)}"
        else:
            mitre_text = "IDs: No MITRE ATT&CK techniques mapped."

        pdf.multi_cell(
            0,
            7,
            mitre_text,
        )

        pdf.ln(2)

        pdf.multi_cell(
            0,
            7,
            (
                "Explanation: "
                + safe_text(
                    analysis.mitre_explanation,
                    "The current logs do not contain that specific detail.",
                )
            ),
        )

        pdf.ln(5)

        # ---------------------------------------------------------
        # 5. IOC Enrichment
        # ---------------------------------------------------------

        pdf.set_font("Helvetica", "B", 14)
        pdf.set_fill_color(240, 240, 240)
        pdf.cell(
            0,
            10,
            "5. IOC Enrichment",
            0,
            1,
            "L",
            fill=True,
        )

        pdf.ln(2)

        pdf.set_font("Helvetica", "", 9)

        enrichments = context.enrichments or []

        if enrichments:

            for ioc in enrichments:

                geo = ioc.geo
                vt = ioc.vt
                abuse = ioc.abuse

                pdf.set_font("Helvetica", "B", 10)

                pdf.cell(
                    0,
                    7,
                    f"{ioc.ip} ({ioc.risk_level})",
                    0,
                    1,
                )

                pdf.set_font("Helvetica", "", 9)

                pdf.multi_cell(
                    0,
                    6,
                    (
                        f"Geo: {geo.city}, {geo.country} "
                        f"(ISP: {geo.isp})"
                    ),
                )

                pdf.multi_cell(
                    0,
                    6,
                    (
                        "VirusTotal: "
                        f"Malicious: {vt.malicious} | "
                        f"Suspicious: {vt.suspicious} | "
                        f"Harmless: {vt.harmless} | "
                        f"Undetected: {vt.undetected} | "
                        f"Reputation: {vt.reputation}"
                    ),
                )

                pdf.multi_cell(
                    0,
                    6,
                    (
                        "AbuseIPDB: "
                        f"Score: {abuse.confidence_score} | "
                        f"Reports: {abuse.total_reports}"
                    ),
                )

                pdf.ln(3)

        else:

            pdf.multi_cell(
                0,
                7,
                "No network or file-based IOCs were correlated with this incident.",
            )

        pdf.ln(3)

        # ---------------------------------------------------------
        # 6. Root Cause
        # ---------------------------------------------------------

        add_section(
            "6. Root Cause",
            analysis.root_cause,
        )

        # ---------------------------------------------------------
        # 7. Response Actions
        # ---------------------------------------------------------

        pdf.set_font("Helvetica", "B", 14)
        pdf.set_fill_color(240, 240, 240)
        pdf.cell(
            0,
            10,
            "7. Response Actions",
            0,
            1,
            "L",
            fill=True,
        )

        pdf.ln(2)

        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(
            0,
            7,
            "Containment:",
            0,
            1,
        )

        pdf.set_font("Helvetica", "", 9)

        if containment_steps:

            for step in containment_steps:
                pdf.multi_cell(
                    0,
                    6,
                    f"- {step}",
                )

        else:

            pdf.multi_cell(
                0,
                6,
                "- No containment action was specified by the AI analysis.",
            )

        pdf.ln(2)

        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(
            0,
            7,
            "Remediation:",
            0,
            1,
        )

        pdf.set_font("Helvetica", "", 9)

        if remediation_steps:

            for step in remediation_steps:
                pdf.multi_cell(
                    0,
                    6,
                    f"- {step}",
                )

        else:

            pdf.multi_cell(
                0,
                6,
                "- No remediation action was specified by the AI analysis.",
            )

        pdf.ln(5)

        # ---------------------------------------------------------
        # 8. SOC Notes
        # ---------------------------------------------------------

        add_section(
            "8. SOC Notes",
            analysis.soc_notes,
        )

        # ---------------------------------------------------------
        # Generate PDF
        # ---------------------------------------------------------

        pdf.output(file_path)