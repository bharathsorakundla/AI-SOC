# backend/reporting/pdf_report.py

from datetime import datetime
import re
from fpdf import FPDF

from backend.reporting.models import ReportContext


def _sanitize_latin1(text: str) -> str:
    """Replace common Unicode punctuation with ASCII equivalents for core Helvetica."""
    replacements = {
        "\u2014": "-",   # em dash
        "\u2013": "-",   # en dash
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "-",   # bullet
        "\u2026": "...",
        "\u00a0": " ",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    # Collapse long unbroken tokens so fpdf2 can wrap cleanly
    text = re.sub(r"(\S{45})(?=\S)", r"\1 ", text)
    return text.encode("latin-1", errors="replace").decode("latin-1")


class SOCPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(100, 100, 100)
        self.set_x(self.l_margin)
        self.cell(
            self.epw,
            10,
            "AI-SOC ENTERPRISE INCIDENT REPORT - INTERNAL ONLY",
            0,
            1,
            "R",
        )
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 100, 100)
        self.cell(
            self.epw,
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
    """Generates a PDF incident report using fpdf2 with safe layout bounds."""

    @staticmethod
    def generate(context: ReportContext, file_path: str):
        pdf = SOCPDF()
        pdf.set_margins(left=15, top=15, right=15)
        pdf.set_auto_page_break(auto=True, margin=20)
        pdf.add_page()

        def safe_text(value, fallback: str) -> str:
            if value is None:
                return _sanitize_latin1(fallback)
            text = str(value).strip()
            if not text:
                return _sanitize_latin1(fallback)
            return _sanitize_latin1(text)

        def section_header(title: str):
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 13)
            pdf.set_fill_color(240, 240, 240)
            pdf.set_text_color(20, 20, 20)
            pdf.cell(pdf.epw, 9, safe_text(title, "Section"), 0, 1, "L", fill=True)
            pdf.ln(2)

        def add_section(title: str, body):
            section_header(title)
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 10)
            pdf.set_text_color(30, 30, 30)
            pdf.multi_cell(
                pdf.epw,
                6.5,
                safe_text(
                    body,
                    "The current logs do not contain that specific detail.",
                ),
            )
            pdf.ln(4)

        incident = context.incident
        analysis = context.analysis

        report_number = safe_text(context.report_number, incident.incident_id)
        threat_level = safe_text(analysis.threat_level, "Unknown").upper()
        confidence = safe_text(analysis.confidence_score, "N/A")
        mitre_ids = incident.mitre_ids or []
        containment_steps = analysis.containment_steps or []
        remediation_steps = analysis.remediation_steps or []

        # Title block
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 20)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(pdf.epw, 13, "SOC Incident Report", 0, 1, "L")

        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(51, 65, 85)
        for line in (
            f"Report Number: {report_number}",
            f"Incident ID: {safe_text(incident.incident_id, 'N/A')}",
            f"Agent: {safe_text(incident.agent_name, 'Unknown')}",
        ):
            pdf.set_x(pdf.l_margin)
            pdf.cell(pdf.epw, 6.5, line, 0, 1, "L")

        pdf.ln(3)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(
            pdf.epw,
            9,
            f"THREAT LEVEL: {threat_level} | CONFIDENCE: {confidence}",
            0,
            1,
            "L",
        )
        pdf.ln(4)

        # 1 & 2. Summaries
        add_section("1. Executive Summary", analysis.executive_summary)
        add_section("2. Technical Summary", analysis.technical_summary)

        # 3. Incident Timeline
        section_header("3. Incident Timeline")
        usable_w = pdf.epw
        ts_w = 36.0
        sev_w = 20.0
        desc_w = max(40.0, usable_w - ts_w - sev_w)

        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_fill_color(226, 232, 240)
        pdf.cell(ts_w, 8, "Timestamp", 1, 0, "L", fill=True)
        pdf.cell(desc_w, 8, "Description", 1, 0, "L", fill=True)
        pdf.cell(sev_w, 8, "Severity", 1, 1, "C", fill=True)

        pdf.set_font("Helvetica", "", 8)
        timeline = incident.timeline or []

        if timeline:
            for event in timeline:
                ts = safe_text(str(event.timestamp)[:19], "N/A")
                desc = safe_text(event.description, "No description available.")
                sev = safe_text(event.severity, "N/A")

                # Compute wrapped line count safely
                lines = pdf.multi_cell(desc_w, 5.5, desc, split_only=True)
                row_h = max(7.0, len(lines) * 5.5 + 1.5)

                if pdf.get_y() + row_h > pdf.page_break_trigger:
                    pdf.add_page()
                    pdf.set_font("Helvetica", "", 8)

                x0 = pdf.l_margin
                y0 = pdf.get_y()

                pdf.set_xy(x0, y0)
                pdf.cell(ts_w, row_h, ts, 1, 0, "L")

                pdf.set_xy(x0 + ts_w, y0)
                pdf.multi_cell(desc_w, 5.5, desc, border=1, align="L")

                pdf.set_xy(x0 + ts_w + desc_w, y0)
                pdf.cell(sev_w, row_h, sev, 1, 0, "C")

                pdf.set_xy(x0, y0 + row_h)
        else:
            pdf.set_x(pdf.l_margin)
            pdf.cell(
                usable_w,
                8,
                "No timeline events available in the current incident data.",
                1,
                1,
                "L",
            )

        pdf.ln(6)

        # 4. MITRE ATT&CK Context
        section_header("4. MITRE ATT&CK Context")
        pdf.set_font("Helvetica", "", 10)
        mitre_line = (
            f"IDs: {', '.join(safe_text(m, '') for m in mitre_ids)}"
            if mitre_ids
            else "IDs: No MITRE ATT&CK techniques mapped."
        )
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 6.5, mitre_line)
        pdf.ln(1.5)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(
            pdf.epw,
            6.5,
            "Explanation: "
            + safe_text(
                analysis.mitre_explanation,
                "The current logs do not contain that specific detail.",
            ),
        )
        pdf.ln(4)

        # 5. IOC Enrichment
        section_header("5. IOC Enrichment")
        enrichments = context.enrichments or []
        if enrichments:
            for ioc in enrichments:
                geo = ioc.geo
                vt = ioc.vt
                abuse = ioc.abuse

                pdf.set_x(pdf.l_margin)
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(
                    pdf.epw,
                    6.5,
                    safe_text(f"{ioc.ip} ({ioc.risk_level})", "IOC"),
                    0,
                    1,
                    "L",
                )

                pdf.set_font("Helvetica", "", 9)
                for info_line in (
                    f"Geo: {geo.city}, {geo.country} (ISP: {geo.isp})",
                    (
                        f"VirusTotal: Malicious: {vt.malicious} | "
                        f"Suspicious: {vt.suspicious} | Harmless: {vt.harmless} | "
                        f"Undetected: {vt.undetected} | Reputation: {vt.reputation}"
                    ),
                    (
                        f"AbuseIPDB: Score: {abuse.confidence_score} | "
                        f"Reports: {abuse.total_reports}"
                    ),
                ):
                    pdf.set_x(pdf.l_margin)
                    pdf.multi_cell(pdf.epw, 5.5, safe_text(info_line, "N/A"))
                pdf.ln(2.5)
        else:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 9)
            pdf.multi_cell(
                pdf.epw,
                6.5,
                "No network or file-based IOCs were correlated with this incident.",
            )
        pdf.ln(3)

        # 6. Root Cause
        add_section("6. Root Cause", analysis.root_cause)

        # 7. Response Actions
        section_header("7. Response Actions")
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(pdf.epw, 6.5, "Containment:", 0, 1, "L")

        pdf.set_font("Helvetica", "", 9)
        if containment_steps:
            for step in containment_steps:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(pdf.epw, 5.5, f"- {safe_text(step, 'N/A')}")
        else:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                pdf.epw,
                5.5,
                "- No containment action was specified by the AI analysis.",
            )

        pdf.ln(2)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(pdf.epw, 6.5, "Remediation:", 0, 1, "L")

        pdf.set_font("Helvetica", "", 9)
        if remediation_steps:
            for step in remediation_steps:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(pdf.epw, 5.5, f"- {safe_text(step, 'N/A')}")
        else:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                pdf.epw,
                5.5,
                "- No remediation action was specified by the AI analysis.",
            )
        pdf.ln(4)

        # 8. SOC Notes
        add_section("8. SOC Notes", analysis.soc_notes)

        pdf.output(file_path)