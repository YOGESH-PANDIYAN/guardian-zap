from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from zapv2 import ZAPv2
import time
import threading
import uuid
import json
import os
import re
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT

app = Flask(__name__)
CORS(app)

# ─── CONFIG ──────────────────────────────────────────────────────────────────
ZAP_ADDRESS = 'localhost'
ZAP_PORT = 8080
ZAP_API_KEY = 'mysecretkey'   # Must match what you used when starting ZAP

# OWASP Top 10 mapping (2021) with CVE examples
OWASP_MAPPING = {
    "SQL Injection": {
        "owasp": "A03:2021 – Injection",
        "cve_examples": ["CVE-2012-1823", "CVE-2019-19781"],
        "description": "Attacker sends malicious SQL queries to manipulate the database.",
        "severity_weight": 10
    },
    "XSS": {
        "owasp": "A03:2021 – Injection",
        "cve_examples": ["CVE-2019-11358", "CVE-2020-11022"],
        "description": "Malicious scripts injected into web pages viewed by other users.",
        "severity_weight": 8
    },
    "Cross Site Scripting": {
        "owasp": "A03:2021 – Injection",
        "cve_examples": ["CVE-2019-11358", "CVE-2020-11022"],
        "description": "Malicious scripts injected into web pages viewed by other users.",
        "severity_weight": 8
    },
    "Path Traversal": {
        "owasp": "A01:2021 – Broken Access Control",
        "cve_examples": ["CVE-2021-41773", "CVE-2019-0193"],
        "description": "Allows attackers to access files outside the web root directory.",
        "severity_weight": 9
    },
    "Remote File Inclusion": {
        "owasp": "A03:2021 – Injection",
        "cve_examples": ["CVE-2011-3379"],
        "description": "Allows attacker to include remote files and execute code on the server.",
        "severity_weight": 10
    },
    "CSRF": {
        "owasp": "A01:2021 – Broken Access Control",
        "cve_examples": ["CVE-2019-10068", "CVE-2020-8816"],
        "description": "Forces authenticated users to unknowingly submit malicious requests.",
        "severity_weight": 7
    },
    "Insecure Direct Object Reference": {
        "owasp": "A01:2021 – Broken Access Control",
        "cve_examples": ["CVE-2018-15473"],
        "description": "Exposes internal references to objects without proper authorization.",
        "severity_weight": 7
    },
    "Sensitive Information Exposure": {
        "owasp": "A02:2021 – Cryptographic Failures",
        "cve_examples": ["CVE-2014-0160", "CVE-2021-3449"],
        "description": "Sensitive data exposed due to weak encryption or improper handling.",
        "severity_weight": 8
    },
    "Cleartext Submission": {
        "owasp": "A02:2021 – Cryptographic Failures",
        "cve_examples": ["CVE-2021-3449"],
        "description": "Sensitive data transmitted without encryption.",
        "severity_weight": 8
    },
    "Missing Security Headers": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "cve_examples": ["CVE-2019-11042"],
        "description": "Important security headers absent, leaving browser-side protections inactive.",
        "severity_weight": 5
    },
    "Information Disclosure": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "cve_examples": ["CVE-2017-9798"],
        "description": "Server leaks sensitive configuration or version information.",
        "severity_weight": 4
    },
    "Outdated Library": {
        "owasp": "A06:2021 – Vulnerable and Outdated Components",
        "cve_examples": ["CVE-2021-44228", "CVE-2021-45046"],
        "description": "Use of software components with known vulnerabilities.",
        "severity_weight": 9
    },
    "Open Redirect": {
        "owasp": "A01:2021 – Broken Access Control",
        "cve_examples": ["CVE-2018-1000531"],
        "description": "Application redirects users to attacker-controlled external URLs.",
        "severity_weight": 6
    },
    "Server Side Request Forgery": {
        "owasp": "A10:2021 – Server-Side Request Forgery",
        "cve_examples": ["CVE-2021-21985", "CVE-2019-0230"],
        "description": "Server is tricked into making requests to unintended internal or external resources.",
        "severity_weight": 9
    },
    "Broken Authentication": {
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "cve_examples": ["CVE-2021-22965", "CVE-2020-36179"],
        "description": "Authentication mechanisms are weak or improperly implemented.",
        "severity_weight": 9
    },
    "Cookie Without Secure Flag": {
        "owasp": "A02:2021 – Cryptographic Failures",
        "cve_examples": ["CVE-2019-16785"],
        "description": "Cookies transmitted over unencrypted connections may be intercepted.",
        "severity_weight": 5
    },
    "Cookie Without HttpOnly Flag": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "cve_examples": ["CVE-2019-16785"],
        "description": "Cookies accessible via JavaScript, enabling session hijacking.",
        "severity_weight": 5
    },
}

# In-memory scan storage
scans = {}

# ─── HELPERS ─────────────────────────────────────────────────────────────────

def normalize_target(target):
    """Ensure target has a scheme."""
    target = target.strip()
    if not target.startswith(('http://', 'https://')):
        target = 'http://' + target
    return target

def get_owasp_info(alert_name):
    """Return OWASP mapping for an alert name."""
    for key, val in OWASP_MAPPING.items():
        if key.lower() in alert_name.lower() or alert_name.lower() in key.lower():
            return val
    return {
        "owasp": "A05:2021 – Security Misconfiguration",
        "cve_examples": [],
        "description": "Security vulnerability requiring further investigation.",
        "severity_weight": 3
    }

def risk_level_from_score(score):
    if score >= 75: return "CRITICAL"
    if score >= 50: return "HIGH"
    if score >= 25: return "MEDIUM"
    if score >= 10: return "LOW"
    return "MINIMAL"

def calculate_risk_score(alerts):
    """Calculate overall risk score 0-100."""
    if not alerts:
        return 0
    severity_scores = {"High": 20, "Medium": 10, "Low": 5, "Informational": 1}
    total = sum(severity_scores.get(a.get('risk', 'Informational'), 1) for a in alerts)
    return min(100, total)

# ─── SCAN THREAD ─────────────────────────────────────────────────────────────

def safe_int(value, default=0):
    """Safely convert ZAP status to int — handles 'does_not_exist' and other strings."""
    try:
        return int(value)
    except (ValueError, TypeError):
        return default

def run_scan(scan_id, target):
    try:
        zap = ZAPv2(apikey=ZAP_API_KEY, proxies={
            'http': f'http://{ZAP_ADDRESS}:{ZAP_PORT}',
            'https': f'http://{ZAP_ADDRESS}:{ZAP_PORT}'
        })

        scans[scan_id].update({
            'status': 'running',
            'stage': 'spider',
            'progress': 5,
            'message': 'Starting Spider — mapping the target...',
            'alerts': [],
            'error': None
        })

        # ── SPIDER ──────────────────────────────────────────────────────────
        # Give ZAP a moment to be fully ready
        time.sleep(3)

        # Limit spider depth to 3 to avoid memory overload
        zap.spider.set_option_max_depth(3, apikey=ZAP_API_KEY)
        zap.spider.set_option_max_children(10, apikey=ZAP_API_KEY)
        zap.spider.set_option_thread_count(2, apikey=ZAP_API_KEY)

        # Limit active scan threads to avoid crashing
        zap.ascan.set_option_thread_per_host(2, apikey=ZAP_API_KEY)
        zap.ascan.set_option_host_per_scan(1, apikey=ZAP_API_KEY)

        spider_id = zap.spider.scan(target, apikey=ZAP_API_KEY)
        time.sleep(3)

        # Wait until spider_id is a valid number
        retries = 0
        while safe_int(spider_id, -1) == -1 and retries < 10:
            time.sleep(2)
            spider_id = zap.spider.scan(target, apikey=ZAP_API_KEY)
            retries += 1

        if safe_int(spider_id, -1) == -1:
            raise Exception("ZAP Spider failed to start. Please make sure ZAP is fully open and the API key matches.")

        spider_timeout = 120  # max 2 minutes for spider
        spider_elapsed = 0
        while spider_elapsed < spider_timeout:
            spider_progress = safe_int(zap.spider.status(spider_id), 0)
            scans[scan_id]['progress'] = 5 + int(spider_progress * 0.20)
            scans[scan_id]['message'] = f'Spider crawling... {spider_progress}% complete'
            if spider_progress >= 100:
                break
            time.sleep(2)
            spider_elapsed += 2

        # Stop spider if still running after timeout
        try:
            zap.spider.stop(spider_id, apikey=ZAP_API_KEY)
        except:
            pass

        scans[scan_id].update({
            'stage': 'passive',
            'progress': 25,
            'message': 'Passive scan — analyzing responses for info leaks & misconfigurations...'
        })

        # ── PASSIVE SCAN ────────────────────────────────────────────────────
        time.sleep(3)
        passive_timeout = 60  # max 60 seconds for passive scan
        elapsed = 0
        while elapsed < passive_timeout:
            records = safe_int(zap.pscan.records_to_scan, 0)
            if records == 0:
                break
            scans[scan_id]['message'] = f'Passive scan — {records} records remaining...'
            time.sleep(2)
            elapsed += 2

        scans[scan_id].update({
            'stage': 'active',
            'progress': 45,
            'message': 'Active scan — sending attack payloads for OWASP Top 10 checks...'
        })

        # ── ACTIVE SCAN ─────────────────────────────────────────────────────
        ascan_id = zap.ascan.scan(target, recurse=True, apikey=ZAP_API_KEY)
        time.sleep(3)

        # Wait until ascan_id is a valid number
        retries = 0
        while safe_int(ascan_id, -1) == -1 and retries < 10:
            time.sleep(2)
            ascan_id = zap.ascan.scan(target, recurse=True, apikey=ZAP_API_KEY)
            retries += 1

        if safe_int(ascan_id, -1) == -1:
            # Active scan failed — skip it and just use passive results
            scans[scan_id]['message'] = 'Active scan unavailable — using passive results only...'
        else:
            ascan_timeout = 300  # max 5 minutes for active scan
            ascan_elapsed = 0
            while ascan_elapsed < ascan_timeout:
                active_progress = safe_int(zap.ascan.status(ascan_id), 0)
                scans[scan_id]['progress'] = 45 + int(active_progress * 0.45)
                scans[scan_id]['message'] = f'Active scan — {active_progress}% — probing for SQL injection, XSS, SSRF...'
                if active_progress >= 100:
                    break
                time.sleep(3)
                ascan_elapsed += 3
            # Stop active scan if still running
            try:
                zap.ascan.stop(ascan_id, apikey=ZAP_API_KEY)
            except:
                pass

        scans[scan_id].update({
            'stage': 'collecting',
            'progress': 92,
            'message': 'Collecting and analyzing results...'
        })

        # ── COLLECT ALERTS ──────────────────────────────────────────────────
        raw_alerts = zap.core.alerts(baseurl=target)
        time.sleep(1)

        enriched = []
        seen = set()
        for alert in raw_alerts:
            key = f"{alert.get('name')}_{alert.get('url')}_{alert.get('param')}"
            if key in seen:
                continue
            seen.add(key)

            owasp_info = get_owasp_info(alert.get('name', ''))
            enriched.append({
                'name': alert.get('name', 'Unknown'),
                'risk': alert.get('risk', 'Informational'),
                'confidence': alert.get('confidence', 'Low'),
                'url': alert.get('url', target),
                'param': alert.get('param', ''),
                'solution': alert.get('solution', 'Refer to OWASP remediation guidance.'),
                'description': owasp_info['description'],
                'owasp': owasp_info['owasp'],
                'cve_examples': owasp_info['cve_examples'],
            })

        risk_score = calculate_risk_score(enriched)
        risk_level = risk_level_from_score(risk_score)

        scans[scan_id].update({
            'status': 'complete',
            'stage': 'done',
            'progress': 100,
            'message': 'Scan complete.',
            'alerts': enriched,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'target': target,
            'completed_at': datetime.now().isoformat()
        })

    except Exception as e:
        scans[scan_id].update({
            'status': 'error',
            'stage': 'error',
            'progress': 0,
            'message': str(e),
            'error': str(e)
        })

# ─── ROUTES ──────────────────────────────────────────────────────────────────

@app.route('/start-scan', methods=['POST'])
def start_scan():
    data = request.json
    target_raw = data.get('target', '').strip()
    if not target_raw:
        return jsonify({'error': 'No target provided'}), 400

    target = normalize_target(target_raw)
    scan_id = str(uuid.uuid4())

    scans[scan_id] = {
        'id': scan_id,
        'target': target,
        'status': 'queued',
        'stage': 'queued',
        'progress': 0,
        'message': 'Scan queued...',
        'alerts': [],
        'risk_score': 0,
        'risk_level': 'MINIMAL',
        'error': None,
        'started_at': datetime.now().isoformat()
    }

    thread = threading.Thread(target=run_scan, args=(scan_id, target), daemon=True)
    thread.start()

    return jsonify({'scan_id': scan_id})


@app.route('/scan-status/<scan_id>', methods=['GET'])
def scan_status(scan_id):
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({'error': 'Scan not found'}), 404
    return jsonify(scan)


@app.route('/download-report/<scan_id>', methods=['GET'])
def download_report(scan_id):
    scan = scans.get(scan_id)
    if not scan or scan['status'] != 'complete':
        return jsonify({'error': 'Scan not complete'}), 400

    import tempfile
    tmp_dir = tempfile.gettempdir()
    path = os.path.join(tmp_dir, f"vulnradar_{scan_id[:8]}.pdf")

    try:
        generate_pdf(scan, path)
    except Exception as e:
        return jsonify({'error': f'PDF generation failed: {str(e)}'}), 500

    return send_file(
        path,
        as_attachment=True,
        download_name=f"vulnradar_report_{scan_id[:8]}.pdf",
        mimetype='application/pdf'
    )


def generate_pdf(scan, path):
    doc = SimpleDocTemplate(
        path, pagesize=A4,
        leftMargin=0.6*inch, rightMargin=0.6*inch,
        topMargin=0.6*inch, bottomMargin=0.6*inch
    )
    story = []

    # ── Styles ──────────────────────────────────────────────────────────
    title_style = ParagraphStyle('T', fontSize=20, fontName='Helvetica-Bold',
        textColor=colors.HexColor('#1a1a2e'), alignment=TA_CENTER, spaceAfter=4)
    subtitle_style = ParagraphStyle('ST', fontSize=10, fontName='Helvetica',
        textColor=colors.HexColor('#555555'), alignment=TA_CENTER, spaceAfter=2)
    section_style = ParagraphStyle('SEC', fontSize=12, fontName='Helvetica-Bold',
        textColor=colors.HexColor('#1a1a2e'), spaceBefore=14, spaceAfter=6)
    body_style = ParagraphStyle('B', fontSize=9, fontName='Helvetica',
        textColor=colors.HexColor('#333333'), spaceAfter=3, leading=14)
    key_style = ParagraphStyle('K', fontSize=8, fontName='Helvetica-Bold',
        textColor=colors.HexColor('#777777'), spaceAfter=2)

    RISK_COLORS = {
        'CRITICAL': '#c0392b', 'HIGH': '#e67e22',
        'MEDIUM':   '#f39c12', 'LOW':  '#27ae60', 'MINIMAL': '#2980b9'
    }
    SEV_COLORS = {
        'High': '#c0392b', 'Medium': '#e67e22',
        'Low':  '#f39c12', 'Informational': '#7f8c8d'
    }

    # ── Header ──────────────────────────────────────────────────────────
    story.append(Paragraph("Guardian ZAP — Vulnerability Scan Report", title_style))
    story.append(Paragraph(f"Target: {scan['target']}", subtitle_style))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%d %B %Y, %H:%M')}", subtitle_style))
    story.append(Spacer(1, 14))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#1a1a2e')))
    story.append(Spacer(1, 12))

    # ── Risk Level Banner ────────────────────────────────────────────────
    rc = colors.HexColor(RISK_COLORS.get(scan['risk_level'], '#888888'))
    risk_banner = Table(
        [[Paragraph(f"RISK LEVEL: {scan['risk_level']}  |  Score: {scan['risk_score']} / 100",
            ParagraphStyle('RB', fontSize=13, fontName='Helvetica-Bold',
                textColor=colors.white, alignment=TA_CENTER))]],
        colWidths=[7.0*inch]
    )
    risk_banner.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), rc),
        ('TOPPADDING',    (0,0), (-1,-1), 10),
        ('BOTTOMPADDING', (0,0), (-1,-1), 10),
        ('LEFTPADDING',   (0,0), (-1,-1), 12),
        ('RIGHTPADDING',  (0,0), (-1,-1), 12),
    ]))
    story.append(risk_banner)
    story.append(Spacer(1, 16))

    # ── Summary Table ────────────────────────────────────────────────────
    alerts = scan['alerts']
    high = sum(1 for a in alerts if a['risk'] == 'High')
    med  = sum(1 for a in alerts if a['risk'] == 'Medium')
    low  = sum(1 for a in alerts if a['risk'] == 'Low')
    info = sum(1 for a in alerts if a['risk'] == 'Informational')

    story.append(Paragraph("SUMMARY", section_style))
    story.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor('#dddddd')))
    story.append(Spacer(1, 6))

    summary_data = [
        [Paragraph('<b>Severity</b>', body_style), Paragraph('<b>Count</b>', body_style)],
        [Paragraph('High',   ParagraphStyle('h', fontSize=9, fontName='Helvetica-Bold', textColor=colors.HexColor('#c0392b'))), str(high)],
        [Paragraph('Medium', ParagraphStyle('m', fontSize=9, fontName='Helvetica-Bold', textColor=colors.HexColor('#e67e22'))), str(med)],
        [Paragraph('Low',    ParagraphStyle('l', fontSize=9, fontName='Helvetica-Bold', textColor=colors.HexColor('#f39c12'))), str(low)],
        [Paragraph('Informational', body_style), str(info)],
        [Paragraph('<b>Total</b>', body_style), Paragraph(f'<b>{len(alerts)}</b>', body_style)],
    ]
    sum_table = Table(summary_data, colWidths=[3.5*inch, 3.5*inch])
    sum_table.setStyle(TableStyle([
        ('BACKGROUND',    (0,0), (-1,0),  colors.HexColor('#1a1a2e')),
        ('TEXTCOLOR',     (0,0), (-1,0),  colors.white),
        ('ROWBACKGROUNDS',(0,1), (-1,-1), [colors.HexColor('#f8f9fa'), colors.white]),
        ('GRID',          (0,0), (-1,-1), 0.4, colors.HexColor('#dddddd')),
        ('TOPPADDING',    (0,0), (-1,-1), 6),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('LEFTPADDING',   (0,0), (-1,-1), 10),
    ]))
    story.append(sum_table)
    story.append(Spacer(1, 20))

    # ── Findings ────────────────────────────────────────────────────────
    story.append(Paragraph("FINDINGS", section_style))
    story.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor('#dddddd')))

    if not alerts:
        story.append(Spacer(1, 10))
        story.append(Paragraph("No vulnerabilities detected. The target appears clean.", body_style))
    else:
        for sev in ['High', 'Medium', 'Low', 'Informational']:
            sev_alerts = [a for a in alerts if a['risk'] == sev]
            if not sev_alerts:
                continue

            sc = colors.HexColor(SEV_COLORS.get(sev, '#888888'))
            story.append(Spacer(1, 10))

            # Severity header
            sev_header = Table(
                [[Paragraph(f"{sev.upper()} SEVERITY — {len(sev_alerts)} issue(s)",
                    ParagraphStyle('SH', fontSize=10, fontName='Helvetica-Bold',
                        textColor=colors.white))]],
                colWidths=[7.0*inch]
            )
            sev_header.setStyle(TableStyle([
                ('BACKGROUND',    (0,0), (-1,-1), sc),
                ('TOPPADDING',    (0,0), (-1,-1), 7),
                ('BOTTOMPADDING', (0,0), (-1,-1), 7),
                ('LEFTPADDING',   (0,0), (-1,-1), 10),
            ]))
            story.append(sev_header)

            for i, alert in enumerate(sev_alerts, 1):
                story.append(Spacer(1, 8))

                # Finding title
                story.append(Paragraph(
                    f"{i}. {alert.get('name', 'Unknown')}",
                    ParagraphStyle('FT', fontSize=10, fontName='Helvetica-Bold',
                        textColor=colors.HexColor('#1a1a2e'), spaceAfter=4)
                ))

                # Details table
                cves = ', '.join(alert.get('cve_examples', [])) or 'None mapped'
                url  = alert.get('url', '')
                if len(url) > 90:
                    url = url[:87] + '...'
                param = alert.get('param', '') or '—'
                solution = alert.get('solution', 'Refer to OWASP remediation guidance.')
                if len(solution) > 400:
                    solution = solution[:397] + '...'

                detail_data = [
                    [Paragraph('OWASP Category', key_style),   Paragraph(alert.get('owasp', ''), body_style)],
                    [Paragraph('Description',    key_style),   Paragraph(alert.get('description', ''), body_style)],
                    [Paragraph('Affected URL',   key_style),   Paragraph(url, body_style)],
                    [Paragraph('Parameter',      key_style),   Paragraph(param, body_style)],
                    [Paragraph('Related CVEs',   key_style),   Paragraph(cves, body_style)],
                    [Paragraph('Confidence',     key_style),   Paragraph(alert.get('confidence', ''), body_style)],
                    [Paragraph('Remediation',    key_style),   Paragraph(solution, body_style)],
                ]
                d_table = Table(detail_data, colWidths=[1.4*inch, 5.6*inch])
                d_table.setStyle(TableStyle([
                    ('BACKGROUND',    (0,0), (0,-1), colors.HexColor('#f4f4f4')),
                    ('VALIGN',        (0,0), (-1,-1), 'TOP'),
                    ('GRID',          (0,0), (-1,-1), 0.3, colors.HexColor('#e0e0e0')),
                    ('TOPPADDING',    (0,0), (-1,-1), 5),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                    ('LEFTPADDING',   (0,0), (-1,-1), 8),
                ]))
                story.append(d_table)
                story.append(Spacer(1, 6))

    # ── Footer ──────────────────────────────────────────────────────────
    story.append(Spacer(1, 20))
    story.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor('#dddddd')))
    story.append(Paragraph(
        "Generated by Guardian ZAP — Powered by OWASP ZAP | For authorized testing only",
        ParagraphStyle('FO', fontSize=7, fontName='Helvetica',
            textColor=colors.HexColor('#aaaaaa'), alignment=TA_CENTER, spaceBefore=6)
    ))

    doc.build(story)


@app.route('/zap-status', methods=['GET'])
def zap_health():
    try:
        zap = ZAPv2(apikey=ZAP_API_KEY, proxies={
            'http': f'http://{ZAP_ADDRESS}:{ZAP_PORT}',
            'https': f'http://{ZAP_ADDRESS}:{ZAP_PORT}'
        })
        version = zap.core.version
        return jsonify({'connected': True, 'version': version})
    except Exception as e:
        return jsonify({'connected': False, 'error': str(e)})


if __name__ == '__main__':
    print("=" * 50)
    print("  ZAP Vulnerability Scanner — Backend")
    print("  Running on http://localhost:5000")
    print("  Make sure ZAP is running on port 8080")
    print("=" * 50)
    app.run(debug=True, port=5000)