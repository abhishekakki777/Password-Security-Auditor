import os
import json
from datetime import datetime

REPORTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'reports')

def generate_report_data(accounts, audit_results, reuse_report):
    """Build structured report data from audit results."""
    os.makedirs(REPORTS_DIR, exist_ok=True)

    scores = [a['strength_score'] for a in audit_results if 'strength_score' in a]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0

    level_counts = {'Very Weak': 0, 'Weak': 0, 'Moderate': 0, 'Strong': 0, 'Very Strong': 0}
    for a in audit_results:
        lvl = a.get('security_level', 'Weak')
        level_counts[lvl] = level_counts.get(lvl, 0) + 1

    report = {
        'title': f"Password Security Audit Report — {datetime.now().strftime('%B %d, %Y')}",
        'generated_at': datetime.now().isoformat(),
        'total_accounts': len(accounts),
        'reused_count': reuse_report.get('reused_count', 0),
        'avg_score': avg_score,
        'weak_count': level_counts.get('Weak', 0) + level_counts.get('Very Weak', 0),
        'moderate_count': level_counts.get('Moderate', 0),
        'strong_count': level_counts.get('Strong', 0),
        'very_strong_count': level_counts.get('Very Strong', 0),
        'level_counts': level_counts,
        'reuse_report': reuse_report,
        'audit_results': audit_results,
        'overall_risk': _calculate_overall_risk(avg_score, reuse_report),
        'executive_summary': _build_summary(len(accounts), avg_score, reuse_report, level_counts),
    }

    return report

def _calculate_overall_risk(avg_score, reuse_report):
    reuse_penalty = reuse_report.get('reused_count', 0) * 5
    effective_score = max(0, avg_score - reuse_penalty)
    if effective_score >= 75:
        return 'Low'
    elif effective_score >= 55:
        return 'Medium'
    elif effective_score >= 35:
        return 'High'
    else:
        return 'Critical'

def _build_summary(total, avg_score, reuse_report, level_counts):
    reused = reuse_report.get('reused_count', 0)
    weak = level_counts.get('Weak', 0) + level_counts.get('Very Weak', 0)
    strong = level_counts.get('Strong', 0) + level_counts.get('Very Strong', 0)
    lines = [
        f"This audit covers {total} account credential(s) with an average security score of {avg_score}/100.",
    ]
    if reused > 0:
        lines.append(f"⚠️  {reused} account(s) share passwords with at least one other account — this represents a significant security risk.")
    if weak > 0:
        lines.append(f"🔴 {weak} password(s) are classified as Weak or Very Weak and require immediate attention.")
    if strong > 0:
        lines.append(f"✅ {strong} password(s) meet strong security standards.")
    return " ".join(lines)

def generate_pdf_report(report_data, output_path=None):
    """Generate a PDF report using reportlab."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
        from reportlab.lib.enums import TA_CENTER, TA_LEFT
    except ImportError:
        return None

    if output_path is None:
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = os.path.join(REPORTS_DIR, f"security_report_{ts}.pdf")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)

    styles = getSampleStyleSheet()
    story = []

    # Title
    title_style = ParagraphStyle('Title', parent=styles['Title'],
                                  fontSize=22, textColor=colors.HexColor('#00d4ff'),
                                  spaceAfter=8, alignment=TA_CENTER)
    sub_style = ParagraphStyle('Sub', parent=styles['Normal'],
                                fontSize=11, textColor=colors.HexColor('#888888'),
                                spaceAfter=20, alignment=TA_CENTER)
    heading_style = ParagraphStyle('Heading', parent=styles['Heading2'],
                                    fontSize=14, textColor=colors.HexColor('#00d4ff'),
                                    spaceBefore=14, spaceAfter=6)
    body_style = ParagraphStyle('Body', parent=styles['Normal'],
                                 fontSize=10, textColor=colors.HexColor('#333333'), spaceAfter=6)
    warn_style = ParagraphStyle('Warn', parent=styles['Normal'],
                                 fontSize=10, textColor=colors.HexColor('#cc0000'), spaceAfter=4)

    story.append(Paragraph("🔒 Password Security Audit Report", title_style))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%B %d, %Y at %H:%M')}", sub_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#00d4ff')))
    story.append(Spacer(1, 0.4*cm))

    # Executive summary
    story.append(Paragraph("Executive Summary", heading_style))
    story.append(Paragraph(report_data.get('executive_summary', ''), body_style))
    story.append(Spacer(1, 0.3*cm))

    # Stats table
    story.append(Paragraph("Overview Statistics", heading_style))
    stats_data = [
        ["Metric", "Value"],
        ["Total Accounts", str(report_data.get('total_accounts', 0))],
        ["Average Security Score", f"{report_data.get('avg_score', 0)}/100"],
        ["Reused Passwords", str(report_data.get('reused_count', 0))],
        ["Weak Passwords", str(report_data.get('weak_count', 0))],
        ["Strong/Very Strong", str(report_data.get('strong_count', 0) + report_data.get('very_strong_count', 0))],
        ["Overall Risk Level", report_data.get('overall_risk', 'Unknown')],
    ]
    t = Table(stats_data, colWidths=[8*cm, 6*cm])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#00d4ff')),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#f8f9fa'), colors.white]),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cccccc')),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.5*cm))

    # Account audit results
    story.append(Paragraph("Detailed Account Analysis", heading_style))
    audit_results = report_data.get('audit_results', [])
    if audit_results:
        table_data = [["Account", "Score", "Level", "Risk", "Issues"]]
        for r in audit_results:
            issues = []
            if r.get('is_common'): issues.append("Common")
            if r.get('is_reused'): issues.append("Reused")
            if not r.get('has_special'): issues.append("No Special")
            if r.get('length', 0) < 12: issues.append("Short")
            table_data.append([
                r.get('account_name', '—'),
                str(r.get('strength_score', 0)),
                r.get('security_level', '—'),
                r.get('risk_level', '—'),
                ", ".join(issues) if issues else "✓ OK"
            ])
        t2 = Table(table_data, colWidths=[4*cm, 2*cm, 3*cm, 3*cm, 4.5*cm])
        t2.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#00d4ff')),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#f8f9fa'), colors.white]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cccccc')),
            ('PADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(t2)

    story.append(Spacer(1, 0.5*cm))

    # Reuse section
    reuse = report_data.get('reuse_report', {})
    if reuse.get('reused_groups'):
        story.append(Paragraph("⚠️  Password Reuse Warnings", heading_style))
        for group in reuse['reused_groups']:
            names = ", ".join(a['account_name'] for a in group['accounts'])
            story.append(Paragraph(f"• Shared password across: {names}", warn_style))
        story.append(Spacer(1, 0.3*cm))

    # Footer
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cccccc')))
    story.append(Spacer(1, 0.2*cm))
    story.append(Paragraph("Generated by Password Security Auditor • Confidential", sub_style))

    doc.build(story)
    return output_path
