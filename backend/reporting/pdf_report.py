# backend/reporting/pdf_report.py
from fpdf import FPDF
from datetime import datetime
from backend.reporting.models import ReportContext

class SOCPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(100, 100, 100)
        self.cell(0, 10, "AI-SOC ENTERPRISE INCIDENT REPORT - INTERNAL ONLY", 0, 1, "R")
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 10, f"Page {self.page_no()} | Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}", 0, 0, "C")

class PDFReportGenerator:
    """Generates a high-fidelity PDF report."""

    @staticmethod
    def generate(context: ReportContext, file_path: str):
        pdf = SOCPDF()
        pdf.add_page()
        
        pdf.set_font("Helvetica", "B", 24)
        pdf.cell(0, 20, f"Incident Report: {context.incident.incident_id}", 0, 1, "L")
        
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 10, f"THREAT LEVEL: {context.analysis.threat_level} | CONFIDENCE: {context.analysis.confidence_score}", 0, 1, "L")
        pdf.ln(10)

        def add_section(title, body):
            pdf.set_font("Helvetica", "B", 14)
            pdf.set_fill_color(240, 240, 240)
            pdf.cell(0, 10, title, 0, 1, "L", fill=True)
            pdf.ln(2)
            pdf.set_font("Helvetica", "", 10)
            pdf.multi_cell(0, 7, str(body))
            pdf.ln(5)

        add_section("1. Executive Summary", context.analysis.executive_summary)
        add_section("2. Technical Summary", context.analysis.technical_summary)
        
        pdf.set_font("Helvetica", "B", 14)
        pdf.cell(0, 10, "3. Incident Timeline", 0, 1, "L")
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(50, 10, "Timestamp", 1)
        pdf.cell(100, 10, "Description", 1)
        pdf.cell(30, 10, "Severity", 1, 1)
        pdf.set_font("Helvetica", "", 9)
        for event in context.incident.timeline:
            pdf.cell(50, 10, str(event.timestamp)[:19], 1)
            pdf.cell(100, 10, str(event.description)[:55], 1)
            pdf.cell(30, 10, str(event.severity), 1, 1)
        pdf.ln(10)

        add_section("4. Root Cause", context.analysis.root_cause)
        pdf.output(file_path)

