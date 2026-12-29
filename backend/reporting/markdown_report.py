# v2/reporting/markdown_report.py

from backend.reporting.models import ReportContext


class MarkdownReportGenerator:
    """Generates a professional Markdown report for GitHub or Wiki documentation."""

    @staticmethod
    def generate(context: ReportContext, file_path: str):
        c = context
        a = c.analysis

        # ---------------------------------------------------------
        # Safe values
        # ---------------------------------------------------------

        threat_level = str(a.threat_level or "Unknown").upper()
        confidence = str(a.confidence_score or "N/A")

        mitre_ids = c.incident.mitre_ids or []

        containment_steps = a.containment_steps or []
        remediation_steps = a.remediation_steps or []

        # ---------------------------------------------------------
        # Report Header
        # ---------------------------------------------------------

        md = f"""# SOC Incident Report: {c.report_number}

## [ {threat_level} ] - Confidence: {confidence}

### 1. Executive Summary
{a.executive_summary or "The current logs do not contain that specific detail."}

### 2. Technical Summary
{a.technical_summary or "The current logs do not contain that specific detail."}

### 3. Attack Timeline

| Timestamp | Event | Severity |
|-----------|-------|----------|
"""

        # ---------------------------------------------------------
        # Timeline
        # ---------------------------------------------------------

        if c.incident.timeline:

            for event in c.incident.timeline:
                md += (
                    f"| {event.timestamp} | "
                    f"{event.description} | "
                    f"{event.severity} |\n"
                )

        else:

            md += (
                "| N/A | No timeline events available in the "
                "current incident data. | N/A |\n"
            )

        # ---------------------------------------------------------
        # MITRE ATT&CK
        # ---------------------------------------------------------

        md += "\n### 4. MITRE ATT&CK Context\n"

        if mitre_ids:
            md += f"- **IDs:** {', '.join(mitre_ids)}\n"
        else:
            md += "- **IDs:** No MITRE ATT&CK techniques mapped.\n"

        md += (
            f"- **Explanation:** "
            f"{a.mitre_explanation or 'The current logs do not contain that specific detail.'}\n"
        )

        # ---------------------------------------------------------
        # IOC Enrichment
        # ---------------------------------------------------------

        md += "\n### 5. IOC Enrichment\n"

        if c.enrichments:

            for ioc in c.enrichments:

                geo = ioc.geo
                vt = ioc.vt
                abuse = ioc.abuse

                md += f"#### {ioc.ip} ({ioc.risk_level})\n"

                md += (
                    f"- **Geo:** "
                    f"{geo.city}, {geo.country} "
                    f"(ISP: {geo.isp})\n"
                )

                md += (
                    f"- **VirusTotal:** "
                    f"Malicious: {vt.malicious} | "
                    f"Suspicious: {vt.suspicious} | "
                    f"Harmless: {vt.harmless} | "
                    f"Undetected: {vt.undetected} | "
                    f"Reputation: {vt.reputation}\n"
                )

                md += (
                    f"- **AbuseIPDB:** "
                    f"Score: {abuse.confidence_score} | "
                    f"Reports: {abuse.total_reports}\n"
                )

                md += "\n"

        else:

            md += (
                "No network or file-based IOCs were correlated "
                "with this incident.\n"
            )

        # ---------------------------------------------------------
        # Root Cause
        # ---------------------------------------------------------

        md += (
            f"\n### 6. Root Cause\n"
            f"{a.root_cause or 'The current logs do not contain that specific detail.'}\n"
        )

        # ---------------------------------------------------------
        # Response Actions
        # ---------------------------------------------------------

        md += "\n### 7. Response Actions\n"

        md += "**Containment:**\n"

        if containment_steps:

            for step in containment_steps:
                md += f"- {step}\n"

        else:

            md += (
                "- No containment action was specified by the AI analysis.\n"
            )

        md += "\n**Remediation:**\n"

        if remediation_steps:

            for step in remediation_steps:
                md += f"- {step}\n"

        else:

            md += (
                "- No remediation action was specified by the AI analysis.\n"
            )

        # ---------------------------------------------------------
        # SOC Notes
        # ---------------------------------------------------------

        md += (
            f"\n### 8. SOC Notes\n"
            f"{a.soc_notes or 'The current logs do not contain that specific detail.'}\n"
        )

        # ---------------------------------------------------------
        # Write Report
        # ---------------------------------------------------------

        with open(file_path, "w", encoding="utf-8") as f:
            f.write(md)