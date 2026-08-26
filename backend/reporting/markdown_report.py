# backend/reporting/markdown_report.py
from backend.reporting.models import ReportContext

class MarkdownReportGenerator:
    """Generates a professional Markdown report for GitHub or Wiki documentation."""

    @staticmethod
    def generate(context: ReportContext, file_path: str):
        c = context
        a = c.analysis
        
        md = f"""# SOC Incident Report: {c.report_number}
## [ {a.threat_level.upper()} ] - Confidence: {a.confidence_score}

### 1. Executive Summary
{a.executive_summary}

### 2. Technical Summary
{a.technical_summary}

### 3. Attack Timeline
| Timestamp | Event | Severity |
|-----------|-------|----------|
"""
        for event in c.incident.timeline:
            md += f"| {event.timestamp} | {event.description} | {event.severity} |\n"

        md += f"\n### 4. MITRE ATT&CK Context\n- **IDs:** {', '.join(c.incident.mitre_ids)}\n"
        md += f"- **Explanation:** {a.mitre_explanation}\n"

        md += "\n### 5. IOC Enrichment\n"
        for ioc in c.enrichments:
            md += f"#### {ioc.ip} ({ioc.risk_level})\n"
            md += f"- **Geo:** {ioc.geo.city}, {ioc.geo.country} (ISP: {ioc.geo.isp})\n"
            md += f"- **VirusTotal:** Malicious: {ioc.vt.malicious} | Reputation: {ioc.vt.reputation}\n"
            md += f"- **AbuseIPDB:** Score: {ioc.abuse.confidence_score} | Reports: {ioc.abuse.total_reports}\n"

        md += f"\n### 6. Root Cause\n{a.root_cause}\n"
        
        md += "\n### 7. Response Actions\n"
        md += "**Containment:**\n- " + "\n- ".join(a.containment_steps) + "\n\n"
        md += "**Remediation:**\n- " + "\n- ".join(a.remediation_steps) + "\n"

        md += f"\n### 8. SOC Notes\n{a.soc_notes}\n"

        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(md)

