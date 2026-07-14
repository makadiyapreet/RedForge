"""
RedForge — Report Generator
Professional PDF and DOCX report generation with CVSS scoring and evidence.
"""

import os
from datetime import datetime, timezone
from pathlib import Path

from backend.reporting.cvss_scorer import CVSSScorer


class ReportGenerator:
    """Generates professional PDF and DOCX penetration test reports."""

    def __init__(self):
        self.scorer = CVSSScorer()

    def generate_pdf(self, scan_data: dict, output_dir: str) -> str:
        """Generate a PDF report using ReportLab."""
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.colors import HexColor, black, white
        from reportlab.lib.units import inch, cm
        from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            PageBreak, HRFlowable,
        )

        scan = scan_data.get("scan", {})
        target = scan_data.get("target", {})
        findings = scan_data.get("findings", [])

        # Sort findings by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 4))

        # Output file
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"RedForge_Report_{target.get('domain', 'scan')}_{timestamp}.pdf"
        filepath = os.path.join(output_dir, filename)
        os.makedirs(output_dir, exist_ok=True)

        doc = SimpleDocTemplate(filepath, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm,
                                topMargin=2*cm, bottomMargin=2*cm)

        # Styles
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle('Title', parent=styles['Title'], fontSize=28,
                                     textColor=HexColor("#FF3B3B"), alignment=TA_CENTER, spaceAfter=12)
        heading_style = ParagraphStyle('Heading', parent=styles['Heading1'], fontSize=16,
                                       textColor=HexColor("#FF3B3B"), spaceBefore=20, spaceAfter=10)
        subheading_style = ParagraphStyle('SubHeading', parent=styles['Heading2'], fontSize=13,
                                          textColor=HexColor("#333333"), spaceBefore=14, spaceAfter=6)
        body_style = ParagraphStyle('Body', parent=styles['Normal'], fontSize=10,
                                    leading=14, alignment=TA_JUSTIFY, spaceAfter=8)
        code_style = ParagraphStyle('Code', parent=styles['Code'], fontSize=8,
                                    leading=10, backColor=HexColor("#F5F5F5"), spaceAfter=6)
        center_style = ParagraphStyle('Center', parent=styles['Normal'], alignment=TA_CENTER, fontSize=10)

        elements = []

        # ── Cover Page ─────────────────────────────────────────────
        elements.append(Spacer(1, 3 * inch))
        elements.append(Paragraph("REDFORGE", title_style))
        elements.append(Paragraph("Penetration Test Report", ParagraphStyle('Subtitle',
                        parent=styles['Title'], fontSize=16, textColor=HexColor("#666666"),
                        alignment=TA_CENTER)))
        elements.append(Spacer(1, 0.5 * inch))
        elements.append(HRFlowable(width="60%", color=HexColor("#FF3B3B"), thickness=2))
        elements.append(Spacer(1, 0.3 * inch))
        elements.append(Paragraph(f"Target: {target.get('domain', 'N/A')}", center_style))
        elements.append(Paragraph(f"Date: {scan.get('started_at', 'N/A')[:10] if scan.get('started_at') else 'N/A'}", center_style))
        elements.append(Paragraph(f"Authorization: {target.get('authorization_reference', 'N/A')}", center_style))
        elements.append(PageBreak())

        # ── Executive Summary ──────────────────────────────────────
        elements.append(Paragraph("1. Executive Summary", heading_style))

        severity_counts = {}
        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        summary_text = (
            f"This report presents the results of an automated penetration test conducted against "
            f"<b>{target.get('domain', 'the target')}</b>. The assessment identified "
            f"<b>{len(findings)} finding(s)</b> across "
            f"{len(scan.get('modules_used', []))} scan module(s)."
        )
        elements.append(Paragraph(summary_text, body_style))

        if severity_counts:
            severity_text = ", ".join(
                f"<b>{count} {sev}</b>" for sev, count in
                sorted(severity_counts.items(), key=lambda x: severity_order.get(x[0], 4))
            )
            elements.append(Paragraph(f"Findings by severity: {severity_text}.", body_style))

        # Severity summary table
        severity_colors = {
            "critical": "#FF3B3B", "high": "#FF6B35",
            "medium": "#FFB800", "low": "#00D9FF", "info": "#8B8B8B",
        }
        table_data = [["Severity", "Count"]]
        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev in severity_counts:
                table_data.append([sev.upper(), str(severity_counts[sev])])

        if len(table_data) > 1:
            t = Table(table_data, colWidths=[3 * inch, 2 * inch])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor("#333333")),
                ('TEXTCOLOR', (0, 0), (-1, 0), white),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 0.5, HexColor("#CCCCCC")),
                ('ALIGN', (1, 0), (1, -1), 'CENTER'),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [HexColor("#F9F9F9"), white]),
            ]))
            elements.append(t)
            elements.append(Spacer(1, 0.3 * inch))

        # ── Scope & Authorization ──────────────────────────────────
        elements.append(Paragraph("2. Scope & Authorization", heading_style))
        elements.append(Paragraph(
            f"<b>Target Domain:</b> {target.get('domain', 'N/A')}<br/>"
            f"<b>Target IP:</b> {target.get('ip', 'N/A')}<br/>"
            f"<b>Authorization:</b> {target.get('authorization_reference', 'N/A')}<br/>"
            f"<b>Scan Date:</b> {scan.get('started_at', 'N/A')}<br/>"
            f"<b>Modules Used:</b> {', '.join(scan.get('modules_used', []))}",
            body_style,
        ))

        # ── Methodology ───────────────────────────────────────────
        elements.append(Paragraph("3. Methodology", heading_style))
        elements.append(Paragraph(
            "The assessment was conducted using RedForge, an automated web exploitation and reporting "
            "framework. The methodology follows OWASP Testing Guide v4 and includes: reconnaissance "
            "(subdomain enumeration, technology fingerprinting, endpoint discovery), vulnerability "
            "detection (injection testing, authentication analysis, access control verification, "
            "security misconfiguration auditing), and automated evidence capture with CVSS 3.1 scoring.",
            body_style,
        ))

        # ── Findings ──────────────────────────────────────────────
        elements.append(PageBreak())
        elements.append(Paragraph("4. Findings", heading_style))

        for i, finding in enumerate(findings, 1):
            sev = finding.get("severity", "info")
            sev_color = severity_colors.get(sev, "#8B8B8B")
            cvss = finding.get("cvss_score", self.scorer.severity_to_score(sev))

            elements.append(Paragraph(
                f"4.{i} [{sev.upper()}] {finding.get('title', 'Untitled')}",
                subheading_style,
            ))

            # CVSS badge
            elements.append(Paragraph(
                f"<b>CVSS Score:</b> {cvss:.1f} | "
                f"<b>Severity:</b> <font color='{sev_color}'>{sev.upper()}</font> | "
                f"<b>Module:</b> {finding.get('module', 'N/A')} | "
                f"<b>OWASP:</b> {finding.get('owasp_category', 'N/A')}",
                body_style,
            ))

            # Description
            elements.append(Paragraph(f"<b>Description:</b>", body_style))
            elements.append(Paragraph(finding.get("description", "No description"), body_style))

            # Remediation
            if finding.get("remediation"):
                elements.append(Paragraph(f"<b>Remediation:</b>", body_style))
                elements.append(Paragraph(finding["remediation"], body_style))

            # Evidence
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            if evidence:
                elements.append(Paragraph(f"<b>Evidence:</b>", body_style))
                for key, value in list(evidence.items())[:5]:
                    val_str = str(value)[:300]
                    elements.append(Paragraph(f"<b>{key}:</b> {val_str}", code_style))

            elements.append(HRFlowable(width="100%", color=HexColor("#EEEEEE"), thickness=1))
            elements.append(Spacer(1, 0.2 * inch))

        # ── Appendix ──────────────────────────────────────────────
        elements.append(PageBreak())
        elements.append(Paragraph("5. Appendix — Full Evidence Log", heading_style))
        elements.append(Paragraph(
            "Detailed request/response evidence for all findings is stored alongside this report "
            "in the evidence directory. Each finding's evidence includes the raw HTTP request, "
            "server response, and any additional notes captured during the scan.",
            body_style,
        ))

        # ── Footer note ───────────────────────────────────────────
        elements.append(Spacer(1, inch))
        elements.append(HRFlowable(width="100%", color=HexColor("#FF3B3B"), thickness=1))
        elements.append(Paragraph(
            "Generated by RedForge — Automated Web Exploitation & Reporting Framework<br/>"
            "This report is confidential. Distribution limited to authorized parties only.",
            ParagraphStyle('Footer', parent=styles['Normal'], fontSize=8, textColor=HexColor("#999999"),
                          alignment=TA_CENTER, spaceBefore=10),
        ))

        # Build PDF
        doc.build(elements)
        return filepath

    def generate_docx(self, scan_data: dict, output_dir: str) -> str:
        """Generate a DOCX report using python-docx."""
        from docx import Document
        from docx.shared import Inches, Pt, RGBColor
        from docx.enum.text import WD_ALIGN_PARAGRAPH

        scan = scan_data.get("scan", {})
        target = scan_data.get("target", {})
        findings = scan_data.get("findings", [])

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 4))

        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"RedForge_Report_{target.get('domain', 'scan')}_{timestamp}.docx"
        filepath = os.path.join(output_dir, filename)
        os.makedirs(output_dir, exist_ok=True)

        doc = Document()

        # Set default font
        style = doc.styles['Normal']
        font = style.font
        font.name = 'Calibri'
        font.size = Pt(11)

        # Title
        title = doc.add_heading('REDFORGE', level=0)
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for run in title.runs:
            run.font.color.rgb = RGBColor(0xFF, 0x3B, 0x3B)

        subtitle = doc.add_paragraph('Penetration Test Report')
        subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER

        doc.add_paragraph(f"Target: {target.get('domain', 'N/A')}")
        doc.add_paragraph(f"Date: {scan.get('started_at', 'N/A')}")
        doc.add_paragraph(f"Authorization: {target.get('authorization_reference', 'N/A')}")
        doc.add_page_break()

        # Executive Summary
        doc.add_heading('1. Executive Summary', level=1)
        severity_counts = {}
        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        doc.add_paragraph(
            f"This assessment identified {len(findings)} finding(s) against {target.get('domain', 'the target')}."
        )

        # Severity table
        if severity_counts:
            table = doc.add_table(rows=1, cols=2)
            table.style = 'Table Grid'
            hdr_cells = table.rows[0].cells
            hdr_cells[0].text = 'Severity'
            hdr_cells[1].text = 'Count'

            for sev in ["critical", "high", "medium", "low", "info"]:
                if sev in severity_counts:
                    row_cells = table.add_row().cells
                    row_cells[0].text = sev.upper()
                    row_cells[1].text = str(severity_counts[sev])

        # Scope
        doc.add_heading('2. Scope & Authorization', level=1)
        doc.add_paragraph(f"Target: {target.get('domain')} ({target.get('ip', 'N/A')})")
        doc.add_paragraph(f"Authorization: {target.get('authorization_reference')}")
        doc.add_paragraph(f"Modules: {', '.join(scan.get('modules_used', []))}")

        # Methodology
        doc.add_heading('3. Methodology', level=1)
        doc.add_paragraph(
            "Assessment conducted using RedForge following OWASP Testing Guide methodology."
        )

        # Findings
        doc.add_page_break()
        doc.add_heading('4. Findings', level=1)

        for i, finding in enumerate(findings, 1):
            sev = finding.get("severity", "info")
            cvss = finding.get("cvss_score", self.scorer.severity_to_score(sev))

            heading = doc.add_heading(f"4.{i} [{sev.upper()}] {finding.get('title', 'Untitled')}", level=2)

            doc.add_paragraph(f"CVSS: {cvss:.1f} | Module: {finding.get('module')} | OWASP: {finding.get('owasp_category', 'N/A')}")
            doc.add_paragraph(finding.get("description", ""))

            if finding.get("remediation"):
                p = doc.add_paragraph()
                p.add_run("Remediation: ").bold = True
                p.add_run(finding["remediation"])

            doc.add_paragraph("─" * 50)

        # Footer
        doc.add_page_break()
        doc.add_heading('5. Appendix', level=1)
        doc.add_paragraph("Evidence files are stored alongside this report.")
        doc.add_paragraph()
        p = doc.add_paragraph("Generated by RedForge — Automated Web Exploitation & Reporting Framework")
        p.runs[0].font.size = Pt(8)
        p.runs[0].font.color.rgb = RGBColor(0x99, 0x99, 0x99)

        doc.save(filepath)
        return filepath
