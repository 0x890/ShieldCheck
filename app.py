import json
import os
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file
import io
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from scanner import ComplianceScanner

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/scan', methods=['POST'])
def scan():
    data = request.json
    target = data.get('target', '')
    scan_types = data.get('scan_types', [])

    if not target or not scan_types:
        return jsonify({'error': 'Target and scan types required'}), 400

    scanner = ComplianceScanner(target)
    results = scanner.run_scan(scan_types)

    return jsonify(results)


@app.route('/api/export/pdf', methods=['POST'])
def export_pdf():
    data = request.json
    pdf_buffer = generate_pdf_report(data)

    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f'compliance_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
    )


@app.route('/api/export/html', methods=['POST'])
def export_html():
    data = request.json
    html_content = generate_html_report(data)

    html_buffer = io.BytesIO(html_content.encode('utf-8'))
    html_buffer.seek(0)

    return send_file(
        html_buffer,
        mimetype='text/html',
        as_attachment=True,
        download_name=f'compliance_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.html'
    )


def generate_pdf_report(data):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=0.5*inch, bottomMargin=0.5*inch)
    elements = []
    styles = getSampleStyleSheet()

    # Custom Styles
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#667eea'),
        spaceAfter=10,
        alignment=TA_CENTER,
        fontName='Helvetica-Bold'
    )

    subtitle_style = ParagraphStyle(
        'Subtitle',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.HexColor('#718096'),
        alignment=TA_CENTER,
        spaceAfter=20
    )

    heading2_style = ParagraphStyle(
        'CustomHeading2',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=colors.HexColor('#2d3748'),
        spaceAfter=10,
        spaceBefore=15,
        fontName='Helvetica-Bold'
    )

    heading3_style = ParagraphStyle(
        'CustomHeading3',
        parent=styles['Heading3'],
        fontSize=12,
        textColor=colors.HexColor('#4a5568'),
        spaceAfter=8,
        spaceBefore=10,
        fontName='Helvetica-Bold'
    )

    # Title
    elements.append(Paragraph("🛡️ Compliance Assessment Report", title_style))
    elements.append(Paragraph(f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", subtitle_style))

    # Executive Summary
    summary_data = [
        ['Target', data.get('target', 'N/A')],
        ['Overall Score', f"{data.get('overall_score', 0)}/100"],
        ['Status', data.get('status', 'Unknown')],
        ['Scans Performed', str(len(data.get('results', {})))]
    ]

    summary_table = Table(summary_data, colWidths=[2 * inch, 4 * inch])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#667eea')),
        ('BACKGROUND', (1, 0), (1, -1), colors.HexColor('#f7fafc')),
        ('TEXTCOLOR', (0, 0), (0, -1), colors.white),
        ('TEXTCOLOR', (1, 0), (1, -1), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
        ('TOPPADDING', (0, 0), (-1, -1), 12),
        ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e0'))
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 0.3 * inch))

    # Detailed Results for each category
    for category, result in data.get('results', {}).items():
        elements.append(PageBreak())

        # Category Title
        elements.append(Paragraph(f"{category.replace('_', ' ').title()}", heading2_style))
        elements.append(Spacer(1, 0.1 * inch))

        # Category Summary
        cat_summary = [
            ['Score', f"{result.get('score', 0)}/100"],
            ['Status', result.get('status', 'Unknown')],
            ['Issues', str(result.get('issues_count', 0))],
            ['Warnings', str(result.get('warnings_count', 0))]
        ]

        cat_table = Table(cat_summary, colWidths=[1.5 * inch, 4.5 * inch])
        cat_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e0')),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(cat_table)
        elements.append(Spacer(1, 0.2 * inch))

        # Detailed information based on category
        details = result.get('details', {})

        # Network Reconnaissance Details
        if category == 'network_reconnaissance' and details:
            if details.get('dns_info'):
                dns = details['dns_info']
                elements.append(Paragraph("🌐 IP & Network Information", heading3_style))

                dns_data = [['Field', 'Value']]
                if dns.get('ip_address'):
                    dns_data.append(['IP Address', dns['ip_address']])
                if dns.get('hostname'):
                    dns_data.append(['Hostname', dns['hostname']])
                if dns.get('reverse_dns') and dns['reverse_dns'] != 'Not available':
                    dns_data.append(['Reverse DNS', dns['reverse_dns']])

                dns_table = Table(dns_data, colWidths=[2 * inch, 4 * inch])
                dns_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4299e1')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
                elements.append(dns_table)
                elements.append(Spacer(1, 0.15 * inch))

                # Hosting Provider
                if dns.get('hosting_provider') and not dns['hosting_provider'].get('error'):
                    provider = dns['hosting_provider']
                    elements.append(Paragraph("🏢 Hosting Provider", heading3_style))

                    provider_data = [
                        ['Organization', provider.get('organization', 'Unknown')],
                        ['ISP', provider.get('isp', 'Unknown')],
                        ['AS Number', provider.get('as_number', 'Unknown')],
                        ['AS Name', provider.get('as_name', 'Unknown')]
                    ]

                    provider_table = Table(provider_data, colWidths=[2 * inch, 4 * inch])
                    provider_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, -1), 8),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                    ]))
                    elements.append(provider_table)
                    elements.append(Spacer(1, 0.15 * inch))

                # Geolocation
                if dns.get('geolocation') and not dns['geolocation'].get('error'):
                    geo = dns['geolocation']
                    elements.append(Paragraph("🗺️ Geolocation", heading3_style))

                    geo_data = [
                        ['Location', f"{geo.get('city', 'N/A')}, {geo.get('region', 'N/A')}, {geo.get('country', 'N/A')} ({geo.get('country_code', 'N/A')})"],
                        ['Timezone', geo.get('timezone', 'N/A')],
                    ]

                    if geo.get('coordinates'):
                        geo_data.append(['Coordinates', f"{geo['coordinates'].get('latitude', 'N/A')}, {geo['coordinates'].get('longitude', 'N/A')}"])

                    geo_table = Table(geo_data, colWidths=[2 * inch, 4 * inch])
                    geo_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, -1), 8),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                    ]))
                    elements.append(geo_table)
                    elements.append(Spacer(1, 0.15 * inch))

            # Open Ports
            if details.get('open_ports'):
                elements.append(Paragraph(f"🔌 Open Ports ({len(details['open_ports'])} found)", heading3_style))

                port_data = [['Port', 'Service', 'Version']]
                for port in details['open_ports']:
                    port_data.append([
                        str(port['port']),
                        port['service'],
                        port.get('version', '-')[:30] if port.get('version') else '-'
                    ])

                port_table = Table(port_data, colWidths=[1 * inch, 2 * inch, 3 * inch])
                port_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f59e0b')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 7),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                ]))
                elements.append(port_table)
                elements.append(Spacer(1, 0.15 * inch))

            # Vulnerabilities
            if details.get('vulnerabilities'):
                elements.append(Paragraph(f"⚠️ Known Vulnerabilities ({len(details['vulnerabilities'])} found)", heading3_style))
                for vuln in details['vulnerabilities']:
                    vuln_text = f"<b>[{vuln['severity']}] {vuln['cve']}</b><br/>{vuln['description']}"
                    elements.append(Paragraph(vuln_text, styles['Normal']))
                    elements.append(Spacer(1, 0.1 * inch))

        # SSL Certificate Details
        if category == 'ssl_certificate' and details:
            if details.get('certificate'):
                cert = details['certificate']
                elements.append(Paragraph("📜 Certificate Information", heading3_style))

                cert_data = [
                    ['Domain', cert.get('domain', 'N/A')],
                    ['Serial Number', cert.get('serial_number', 'N/A')],
                    ['Signature Algorithm', cert.get('signature_algorithm', 'N/A')],
                ]

                cert_table = Table(cert_data, colWidths=[2 * inch, 4 * inch])
                cert_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
                elements.append(cert_table)
                elements.append(Spacer(1, 0.15 * inch))

            if details.get('issuer_details'):
                issuer = details['issuer_details']
                elements.append(Paragraph("🏛️ Issued By", heading3_style))

                issuer_data = [
                    ['Certificate Authority', issuer.get('common_name', 'N/A')],
                ]
                if issuer.get('organization'):
                    issuer_data.append(['Organization', issuer['organization']])
                if issuer.get('country'):
                    issuer_data.append(['Country', issuer['country']])

                issuer_table = Table(issuer_data, colWidths=[2 * inch, 4 * inch])
                issuer_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
                elements.append(issuer_table)
                elements.append(Spacer(1, 0.15 * inch))

            if details.get('validity'):
                validity = details['validity']
                elements.append(Paragraph("⏰ Validity Period", heading3_style))

                validity_data = [
                    ['Status', validity.get('status', 'N/A')],
                    ['Issued On', validity.get('issued_on', 'N/A')],
                    ['Expires On', validity.get('expires_on', 'N/A')],
                ]
                if validity.get('days_until_expiry') is not None:
                    validity_data.append(['Days Until Expiry', str(validity['days_until_expiry'])])

                validity_table = Table(validity_data, colWidths=[2 * inch, 4 * inch])
                validity_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
                elements.append(validity_table)
                elements.append(Spacer(1, 0.15 * inch))

            if details.get('tls_protocols'):
                tls = details['tls_protocols']
                elements.append(Paragraph("🔐 TLS Configuration", heading3_style))

                tls_data = [
                    ['Negotiated Protocol', tls.get('negotiated', 'N/A')],
                ]
                if tls.get('supported'):
                    tls_data.append(['Supported Protocols', ', '.join(tls['supported'])])

                tls_table = Table(tls_data, colWidths=[2 * inch, 4 * inch])
                tls_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
                elements.append(tls_table)
                elements.append(Spacer(1, 0.15 * inch))

            if details.get('key_info'):
                key = details['key_info']
                elements.append(Paragraph("🔑 Public Key", heading3_style))

                key_data = [
                    ['Type', key.get('type', 'N/A')],
                    ['Size', f"{key.get('size', 'N/A')} bits"],
                    ['Strength', key.get('strength', 'N/A')],
                ]

                key_table = Table(key_data, colWidths=[2 * inch, 4 * inch])
                key_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
                elements.append(key_table)
                elements.append(Spacer(1, 0.15 * inch))

            if details.get('chain'):
                chain = details['chain']
                elements.append(Paragraph("🔗 Certificate Chain", heading3_style))

                chain_data = [
                    ['Length', f"{chain.get('length', 'N/A')} certificate(s)"],
                    ['Trusted', 'Yes' if chain.get('trusted') else 'No'],
                    ['Validation', chain.get('validation_status', 'N/A')],
                ]

                chain_table = Table(chain_data, colWidths=[2 * inch, 4 * inch])
                chain_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e2e8f0')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
                elements.append(chain_table)
                elements.append(Spacer(1, 0.15 * inch))

            # SANs
            if details.get('extensions', {}).get('subject_alternative_names'):
                sans = details['extensions']['subject_alternative_names']
                if sans:
                    elements.append(Paragraph(f"📋 Subject Alternative Names ({len(sans)} domains)", heading3_style))
                    sans_text = ', '.join(sans[:20])
                    if len(sans) > 20:
                        sans_text += f" ... and {len(sans) - 20} more"
                    elements.append(Paragraph(sans_text, styles['Normal']))
                    elements.append(Spacer(1, 0.15 * inch))

        # Issues and Warnings
        if result.get('issues'):
            elements.append(Paragraph("⚠️ Issues", heading3_style))
            for issue in result['issues']:
                elements.append(Paragraph(f"• {issue}", styles['Normal']))
            elements.append(Spacer(1, 0.1 * inch))

        if result.get('warnings'):
            elements.append(Paragraph("⚡ Warnings", heading3_style))
            for warning in result['warnings']:
                elements.append(Paragraph(f"• {warning}", styles['Normal']))
            elements.append(Spacer(1, 0.1 * inch))

    doc.build(elements)
    buffer.seek(0)
    return buffer


def generate_html_report(data):
    # Build detailed HTML sections for each category
    detailed_sections = ""

    for category, result in data.get('results', {}).items():
        details = result.get('details', {})
        category_html = f"""
        <div class="category-section">
            <h2 class="category-title">{category.replace('_', ' ').title()}</h2>

            <div class="score-grid">
                <div class="score-item">
                    <div class="score-value score-{get_score_class(result.get('score', 0))}">{result.get('score', 0)}</div>
                    <div class="score-label">Score</div>
                </div>
                <div class="score-item">
                    <div class="score-badge status-{get_score_class(result.get('score', 0))}">{result.get('status', 'Unknown')}</div>
                    <div class="score-label">Status</div>
                </div>
                <div class="score-item">
                    <div class="score-value">{result.get('issues_count', 0)}</div>
                    <div class="score-label">Issues</div>
                </div>
                <div class="score-item">
                    <div class="score-value">{result.get('warnings_count', 0)}</div>
                    <div class="score-label">Warnings</div>
                </div>
            </div>
        """

        # Network Reconnaissance Details
        if category == 'network_reconnaissance' and details:
            if details.get('dns_info'):
                dns = details['dns_info']
                category_html += f"""
                <div class="detail-card card-blue">
                    <h3>🌐 IP & Network Information</h3>
                    <div class="detail-grid">
                        <div><strong>IP Address:</strong> <code class="ip-addr">{dns.get('ip_address', 'N/A')}</code></div>
                        <div><strong>Hostname:</strong> {dns.get('hostname', 'N/A')}</div>
                """
                if dns.get('reverse_dns') and dns['reverse_dns'] != 'Not available':
                    category_html += f"<div class='span-2'><strong>Reverse DNS:</strong> <code>{dns['reverse_dns']}</code></div>"
                category_html += "</div></div>"

                # Hosting Provider
                if dns.get('hosting_provider') and not dns['hosting_provider'].get('error'):
                    provider = dns['hosting_provider']
                    category_html += f"""
                    <div class="detail-card card-purple">
                        <h3>🏢 Hosting Provider</h3>
                        <div class="detail-grid">
                            <div><strong>Organization:</strong> {provider.get('organization', 'Unknown')}</div>
                            <div><strong>ISP:</strong> {provider.get('isp', 'Unknown')}</div>
                            <div><strong>AS Number:</strong> <code>{provider.get('as_number', 'Unknown')}</code></div>
                            <div><strong>AS Name:</strong> {provider.get('as_name', 'Unknown')}</div>
                        </div>
                    </div>
                    """

                # Geolocation
                if dns.get('geolocation') and not dns['geolocation'].get('error'):
                    geo = dns['geolocation']
                    category_html += f"""
                    <div class="detail-card card-green">
                        <h3>🗺️ Geolocation</h3>
                        <div class="detail-grid">
                            <div class="span-2"><strong>Location:</strong> {geo.get('city', 'N/A')}, {geo.get('region', 'N/A')}, {geo.get('country', 'N/A')} ({geo.get('country_code', 'N/A')})</div>
                            <div><strong>Timezone:</strong> {geo.get('timezone', 'N/A')}</div>
                    """
                    if geo.get('coordinates'):
                        category_html += f"<div><strong>Coordinates:</strong> {geo['coordinates'].get('latitude', 'N/A')}, {geo['coordinates'].get('longitude', 'N/A')}</div>"
                    category_html += "</div></div>"

            # Open Ports
            if details.get('open_ports'):
                category_html += f"""
                <div class="detail-card card-amber">
                    <h3>🔌 Open Ports <span class="badge badge-amber">{len(details['open_ports'])}</span></h3>
                    <div class="table-container">
                        <table class="ports-table">
                            <thead>
                                <tr>
                                    <th>Port</th>
                                    <th>Service</th>
                                    <th>Version</th>
                                </tr>
                            </thead>
                            <tbody>
                """
                for port in details['open_ports']:
                    port_class = 'risky-port' if port['port'] in [21, 23, 3389, 3306, 5432, 27017] else ''
                    category_html += f"""
                    <tr>
                        <td class="{port_class}"><strong>{port['port']}</strong></td>
                        <td>{port['service']}</td>
                        <td><code>{port.get('version', '-')}</code></td>
                    </tr>
                    """
                category_html += "</tbody></table></div></div>"

            # Vulnerabilities
            if details.get('vulnerabilities'):
                category_html += f"""
                <div class="detail-card card-red">
                    <h3>⚠️ Known Vulnerabilities</h3>
                """
                for vuln in details['vulnerabilities']:
                    severity_class = vuln['severity'].lower()
                    category_html += f"""
                    <div class="vuln-item vuln-{severity_class}">
                        <div class="vuln-header">[{vuln['severity']}] {vuln['cve']}</div>
                        <div class="vuln-desc">{vuln['description']}</div>
                    </div>
                    """
                category_html += "</div>"

        # SSL Certificate Details
        if category == 'ssl_certificate' and details:
            if details.get('certificate'):
                cert = details['certificate']
                category_html += f"""
                <div class="detail-card card-violet">
                    <h3>📜 Certificate Information</h3>
                    <div class="detail-grid">
                        <div><strong>Domain:</strong> <span class="highlight">{cert.get('domain', 'N/A')}</span></div>
                        <div class="span-2"><strong>Serial Number:</strong> <code>{cert.get('serial_number', 'N/A')}</code></div>
                        <div class="span-2"><strong>Signature Algorithm:</strong> {cert.get('signature_algorithm', 'N/A')}</div>
                    </div>
                </div>
                """

            if details.get('issuer_details'):
                issuer = details['issuer_details']
                category_html += f"""
                <div class="detail-card card-indigo">
                    <h3>🏛️ Issued By</h3>
                    <div class="detail-grid">
                        <div><strong>CA:</strong> <span class="highlight">{issuer.get('common_name', 'N/A')}</span></div>
                """
                if issuer.get('organization'):
                    category_html += f"<div><strong>Organization:</strong> {issuer['organization']}</div>"
                if issuer.get('country'):
                    category_html += f"<div><strong>Country:</strong> {issuer['country']}</div>"
                category_html += "</div></div>"

            if details.get('validity'):
                validity = details['validity']
                status_class = 'valid' if validity.get('status') == 'Valid' else 'expired'
                category_html += f"""
                <div class="detail-card card-{status_class}">
                    <h3>⏰ Validity Period</h3>
                    <div class="detail-grid">
                        <div><strong>Status:</strong> <span class="status-{status_class}">{validity.get('status', 'N/A')}</span></div>
                        <div><strong>Issued:</strong> {validity.get('issued_on', 'N/A')}</div>
                        <div><strong>Expires:</strong> {validity.get('expires_on', 'N/A')}</div>
                """
                if validity.get('days_until_expiry') is not None:
                    days_class = 'expiring-soon' if validity['days_until_expiry'] < 30 else 'valid'
                    category_html += f"<div><strong>Days Until Expiry:</strong> <span class='status-{days_class}'>{validity['days_until_expiry']}</span></div>"
                category_html += "</div></div>"

            if details.get('tls_protocols'):
                tls = details['tls_protocols']
                category_html += f"""
                <div class="detail-card card-teal">
                    <h3>🔐 TLS Configuration</h3>
                    <div class="detail-grid">
                        <div><strong>Negotiated:</strong> <span class="highlight">{tls.get('negotiated', 'N/A')}</span></div>
                """
                if tls.get('supported'):
                    category_html += f"<div><strong>Supported:</strong> {', '.join(tls['supported'])}</div>"
                category_html += "</div></div>"

            if details.get('key_info'):
                key = details['key_info']
                category_html += f"""
                <div class="detail-card card-pink">
                    <h3>🔑 Public Key</h3>
                    <div class="detail-grid">
                        <div><strong>Type:</strong> {key.get('type', 'N/A')}</div>
                        <div><strong>Size:</strong> {key.get('size', 'N/A')} bits</div>
                        <div><strong>Strength:</strong> <span class="key-strength-{key.get('strength', '').lower()}">{key.get('strength', 'N/A')}</span></div>
                    </div>
                </div>
                """

            if details.get('chain'):
                chain = details['chain']
                trust_class = 'trusted' if chain.get('trusted') else 'untrusted'
                category_html += f"""
                <div class="detail-card card-{trust_class}">
                    <h3>🔗 Certificate Chain</h3>
                    <div class="detail-grid">
                        <div><strong>Length:</strong> {chain.get('length', 'N/A')} certificate(s)</div>
                        <div><strong>Trusted:</strong> <span class="status-{trust_class}">{'Yes ✓' if chain.get('trusted') else 'No ✗'}</span></div>
                        <div class="span-2"><strong>Validation:</strong> {chain.get('validation_status', 'N/A')}</div>
                    </div>
                </div>
                """

            # SANs
            if details.get('extensions', {}).get('subject_alternative_names'):
                sans = details['extensions']['subject_alternative_names']
                if sans:
                    category_html += f"""
                    <div class="detail-card card-gray">
                        <h3>📋 Subject Alternative Names <span class="badge badge-gray">{len(sans)}</span></h3>
                        <div class="sans-grid">
                    """
                    for san in sans[:30]:
                        category_html += f"<code>{san}</code>"
                    if len(sans) > 30:
                        category_html += f"<div class='sans-more'>... and {len(sans) - 30} more domains</div>"
                    category_html += "</div></div>"

        # Issues and Warnings
        if result.get('issues'):
            category_html += "<div class='issues-section'><h3>⚠️ Issues</h3><ul class='issues-list'>"
            for issue in result['issues']:
                category_html += f"<li>{issue}</li>"
            category_html += "</ul></div>"

        if result.get('warnings'):
            category_html += "<div class='warnings-section'><h3>⚡ Warnings</h3><ul class='warnings-list'>"
            for warning in result['warnings']:
                category_html += f"<li>{warning}</li>"
            category_html += "</ul></div>"

        category_html += "</div>"  # Close category-section
        detailed_sections += category_html

    # Complete HTML document
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Compliance Assessment Report - {data.get('target', 'N/A')}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
        body {{ font-family: 'Inter', sans-serif; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); }}
        .container {{ max-width: 1200px; margin: 40px auto; background: white; padding: 40px; border-radius: 16px; box-shadow: 0 20px 60px rgba(0,0,0,0.3); }}
        .header {{ text-align: center; margin-bottom: 40px; }}
        .header h1 {{ font-size: 2.5rem; font-weight: 800; color: #667eea; margin-bottom: 10px; }}
        .header .subtitle {{ color: #718096; font-size: 1rem; }}
        .summary-card {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 12px; margin-bottom: 30px; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-top: 20px; }}
        .summary-item {{ background: rgba(255,255,255,0.2); padding: 15px; border-radius: 8px; }}
        .summary-label {{ font-size: 0.875rem; opacity: 0.9; margin-bottom: 5px; }}
        .summary-value {{ font-size: 1.5rem; font-weight: 700; }}
        .overall-score {{ font-size: 4rem; font-weight: 800; text-align: center; margin: 30px 0; }}
        .score-excellent {{ color: #10b981; }}
        .score-good {{ color: #3b82f6; }}
        .score-fair {{ color: #f59e0b; }}
        .score-poor {{ color: #ef4444; }}
        .category-section {{ margin: 40px 0; page-break-after: always; }}
        .category-title {{ font-size: 1.875rem; font-weight: 700; color: #2d3748; margin-bottom: 20px; border-bottom: 3px solid #667eea; padding-bottom: 10px; }}
        .score-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }}
        .score-item {{ background: #f7fafc; padding: 20px; border-radius: 8px; text-align: center; }}
        .score-value {{ font-size: 2rem; font-weight: 700; }}
        .score-label {{ font-size: 0.75rem; color: #718096; margin-top: 5px; text-transform: uppercase; }}
        .score-badge {{ display: inline-block; padding: 8px 16px; border-radius: 20px; font-weight: 600; font-size: 0.875rem; }}
        .status-excellent {{ background: #d1fae5; color: #065f46; }}
        .status-good {{ background: #dbeafe; color: #1e40af; }}
        .status-fair {{ background: #fef3c7; color: #92400e; }}
        .status-poor {{ background: #fee2e2; color: #991b1b; }}
        .detail-card {{ margin: 20px 0; padding: 20px; border-radius: 12px; border: 2px solid; }}
        .detail-card h3 {{ font-size: 1.25rem; font-weight: 700; margin-bottom: 15px; }}
        .detail-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 15px; }}
        .detail-grid div {{ padding: 8px 0; }}
        .span-2 {{ grid-column: span 2; }}
        .card-blue {{ background: #eff6ff; border-color: #3b82f6; }}
        .card-purple {{ background: #faf5ff; border-color: #a855f7; }}
        .card-green {{ background: #f0fdf4; border-color: #10b981; }}
        .card-amber {{ background: #fffbeb; border-color: #f59e0b; }}
        .card-red {{ background: #fef2f2; border-color: #ef4444; }}
        .card-violet {{ background: #f5f3ff; border-color: #8b5cf6; }}
        .card-indigo {{ background: #eef2ff; border-color: #6366f1; }}
        .card-teal {{ background: #f0fdfa; border-color: #14b8a6; }}
        .card-pink {{ background: #fdf2f8; border-color: #ec4899; }}
        .card-gray {{ background: #f9fafb; border-color: #6b7280; }}
        .card-valid {{ background: #f0fdf4; border-color: #10b981; }}
        .card-expired {{ background: #fef2f2; border-color: #ef4444; }}
        .card-trusted {{ background: #f0fdf4; border-color: #10b981; }}
        .card-untrusted {{ background: #fef2f2; border-color: #ef4444; }}
        code {{ background: #1e293b; color: #e2e8f0; padding: 2px 6px; border-radius: 4px; font-size: 0.875rem; font-family: 'Courier New', monospace; }}
        .ip-addr {{ background: #3b82f6; color: white; font-weight: 700; padding: 4px 8px; }}
        .highlight {{ color: #667eea; font-weight: 600; }}
        .table-container {{ overflow-x: auto; }}
        .ports-table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
        .ports-table th {{ background: #f59e0b; color: white; padding: 10px; text-align: left; font-weight: 600; }}
        .ports-table td {{ padding: 10px; border-bottom: 1px solid #e5e7eb; }}
        .ports-table tr:hover {{ background: #fefce8; }}
        .risky-port {{ color: #ef4444; font-weight: 700; }}
        .badge {{ display: inline-block; padding: 4px 12px; border-radius: 12px; font-size: 0.75rem; font-weight: 700; margin-left: 8px; }}
        .badge-amber {{ background: #fbbf24; color: #78350f; }}
        .badge-gray {{ background: #9ca3af; color: white; }}
        .vuln-item {{ margin: 10px 0; padding: 15px; border-left: 4px solid; border-radius: 6px; }}
        .vuln-critical {{ background: #fee2e2; border-color: #ef4444; }}
        .vuln-high {{ background: #fed7aa; border-color: #f97316; }}
        .vuln-medium {{ background: #fef3c7; border-color: #f59e0b; }}
        .vuln-low {{ background: #dbeafe; border-color: #3b82f6; }}
        .vuln-header {{ font-weight: 700; margin-bottom: 5px; }}
        .vuln-desc {{ font-size: 0.875rem; color: #4b5563; }}
        .sans-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 8px; margin-top: 10px; }}
        .sans-more {{ grid-column: 1 / -1; text-align: center; color: #6b7280; font-style: italic; padding: 10px; }}
        .issues-section, .warnings-section {{ margin: 20px 0; padding: 20px; border-radius: 8px; }}
        .issues-section {{ background: #fef2f2; border-left: 4px solid #ef4444; }}
        .warnings-section {{ background: #fef3c7; border-left: 4px solid #f59e0b; }}
        .issues-section h3, .warnings-section h3 {{ margin-bottom: 10px; font-weight: 700; }}
        .issues-list, .warnings-list {{ padding-left: 20px; }}
        .issues-list li, .warnings-list li {{ margin: 5px 0; }}
        .status-valid {{ color: #10b981; font-weight: 700; }}
        .status-expired {{ color: #ef4444; font-weight: 700; }}
        .status-expiring-soon {{ color: #f59e0b; font-weight: 700; }}
        .status-trusted {{ color: #10b981; font-weight: 700; }}
        .status-untrusted {{ color: #ef4444; font-weight: 700; }}
        .key-strength-strong {{ color: #10b981; font-weight: 700; }}
        .key-strength-adequate {{ color: #f59e0b; font-weight: 700; }}
        .key-strength-weak {{ color: #ef4444; font-weight: 700; }}
        @media print {{
            body {{ background: white; }}
            .container {{ box-shadow: none; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Compliance Assessment Report</h1>
            <p class="subtitle">Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>

        <div class="summary-card">
            <h2 style="font-size: 1.5rem; margin-bottom: 10px;">Executive Summary</h2>
            <div class="summary-grid">
                <div class="summary-item">
                    <div class="summary-label">Target</div>
                    <div class="summary-value">{data.get('target', 'N/A')}</div>
                </div>
                <div class="summary-item">
                    <div class="summary-label">Overall Score</div>
                    <div class="summary-value">{data.get('overall_score', 0)}/100</div>
                </div>
                <div class="summary-item">
                    <div class="summary-label">Status</div>
                    <div class="summary-value">{data.get('status', 'Unknown')}</div>
                </div>
                <div class="summary-item">
                    <div class="summary-label">Scans Performed</div>
                    <div class="summary-value">{len(data.get('results', {}))}</div>
                </div>
            </div>
        </div>

        <div class="overall-score score-{get_score_class(data.get('overall_score', 0))}">
            {data.get('overall_score', 0)}/100
        </div>

        {detailed_sections}

        <div style="margin-top: 60px; padding-top: 20px; border-top: 2px solid #e5e7eb; text-align: center; color: #9ca3af; font-size: 0.875rem;">
            <p>This report was generated by the Compliance Assessment Tool</p>
            <p>© {datetime.now().year} - Professional Security Scanner</p>
        </div>
    </div>
</body>
</html>
"""
    return html

def get_score_class(score):
    """Helper function to get CSS class based on score"""
    if score >= 90:
        return 'excellent'
    elif score >= 75:
        return 'good'
    elif score >= 50:
        return 'fair'
    else:
        return 'poor'


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)