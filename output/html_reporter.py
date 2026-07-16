from datetime import datetime
from html import escape

class HTMLReporter:
    def __init__(self):
        self.template = '''
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Scan Report - {target}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0d1117; color: #c9d1d9; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ color: #58a6ff; margin-bottom: 10px; font-size: 2.5em; }}
        h2 {{ color: #79c0ff; margin-top: 30px; margin-bottom: 15px; border-bottom: 2px solid #30363d; padding-bottom: 10px; }}
        h3 {{ color: #8b949e; margin-top: 20px; margin-bottom: 10px; }}
        .meta {{ color: #8b949e; margin-bottom: 30px; }}
        .section {{ background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 20px; margin-bottom: 20px; }}
        table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
        th {{ background: #21262d; padding: 12px; text-align: left; border: 1px solid #30363d; color: #58a6ff; }}
        td {{ padding: 10px 12px; border: 1px solid #30363d; }}
        .critical {{ color: #ff7b72; font-weight: bold; }}
        .high {{ color: #ffa657; font-weight: bold; }}
        .medium {{ color: #d29922; }}
        .low {{ color: #79c0ff; }}
        .success {{ color: #3fb950; }}
        .status-open {{ background: #238636; color: white; padding: 3px 8px; border-radius: 3px; font-size: 0.9em; }}
        .badge {{ display: inline-block; padding: 4px 10px; border-radius: 12px; font-size: 0.85em; margin: 2px; }}
        .badge-critical {{ background: #da3633; color: white; }}
        .badge-high {{ background: #fb8500; color: white; }}
        .badge-medium {{ background: #d29922; color: #0d1117; }}
        .badge-low {{ background: #58a6ff; color: #0d1117; }}
        pre {{ background: #0d1117; border: 1px solid #30363d; padding: 15px; border-radius: 6px; overflow-x: auto; }}
        code {{ font-family: 'Consolas', 'Monaco', monospace; color: #79c0ff; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }}
        .summary-card {{ background: #21262d; padding: 20px; border-radius: 6px; border-left: 4px solid #58a6ff; }}
        .summary-card h4 {{ color: #8b949e; font-size: 0.9em; margin-bottom: 5px; }}
        .summary-card .value {{ font-size: 2em; color: #58a6ff; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Scan Report</h1>
        <div class="meta">
            <strong>Target:</strong> {target}<br>
            <strong>Scan Date:</strong> {scan_date}<br>
            <strong>Duration:</strong> {duration}s
        </div>
        
        <div class="summary-grid">
            <div class="summary-card">
                <h4>Open Ports</h4>
                <div class="value">{open_ports}</div>
            </div>
            <div class="summary-card">
                <h4>Total Scanned</h4>
                <div class="value">{ports_scanned}</div>
            </div>
            <div class="summary-card">
                <h4>Vulnerabilities</h4>
                <div class="value">{total_vulns}</div>
            </div>
            <div class="summary-card">
                <h4>Risk Level</h4>
                <div class="value {risk_class}">{risk_level}</div>
            </div>
        </div>
        
        {sections}
    </div>
</body>
</html>
        '''
    
    def generate(self, scan_data, target):
        sections_html = []

        deanon_section = scan_data.get('deanon')
        if isinstance(deanon_section, dict) and deanon_section and 'risk_level' not in deanon_section:
            deanon_section = next(iter(deanon_section.values()), None)
        
        if scan_data.get('results'):
            ports_html = '<div class="section"><h2>Open Ports</h2><table><tr><th>Port</th><th>State</th><th>Service</th><th>Version</th></tr>'
            for result in scan_data['results'][:20]:
                service = escape(str(result.get('service', 'unknown')))
                version = escape(str(result.get('version', '')))
                ports_html += f'<tr><td>{result["port"]}/tcp</td><td><span class="status-open">OPEN</span></td><td>{service}</td><td>{version}</td></tr>'
            ports_html += '</table></div>'
            sections_html.append(ports_html)
        
        if scan_data.get('vulnerabilities'):
            vuln_data = scan_data['vulnerabilities']
            vulns_html = f'<div class="section"><h2>Vulnerabilities</h2>'
            vulns_html += f'<p>Total Found: <strong>{vuln_data["total_found"]}</strong></p>'
            
            if vuln_data.get('severity_counts'):
                counts = vuln_data['severity_counts']
                vulns_html += '<div style="margin: 15px 0;">'
                if counts.get('CRITICAL', 0) > 0:
                    vulns_html += f'<span class="badge badge-critical">CRITICAL: {counts["CRITICAL"]}</span>'
                if counts.get('HIGH', 0) > 0:
                    vulns_html += f'<span class="badge badge-high">HIGH: {counts["HIGH"]}</span>'
                if counts.get('MEDIUM', 0) > 0:
                    vulns_html += f'<span class="badge badge-medium">MEDIUM: {counts["MEDIUM"]}</span>'
                vulns_html += '</div>'
            
            if vuln_data.get('vulnerabilities'):
                vulns_html += '<table><tr><th>Type</th><th>Severity</th><th>Path</th><th>Payload</th></tr>'
                for vuln in vuln_data['vulnerabilities'][:15]:
                    severity_class = vuln['severity'].lower()
                    vulns_html += f'<tr><td>{escape(str(vuln["type"]))}</td><td><span class="{severity_class}">{escape(str(vuln["severity"]))}</span></td><td><code>{escape(str(vuln.get("path", "N/A")))}</code></td><td><code>{escape(str(vuln.get("payload", ""))[:50])}</code></td></tr>'
                vulns_html += '</table>'
            
            vulns_html += '</div>'
            sections_html.append(vulns_html)
        
        if deanon_section:
            deanon = deanon_section
            if 'error' not in deanon:
                deanon_html = f'<div class="section"><h2>Deanonymization Analysis</h2>'
                deanon_html += f'<p class="{deanon["risk_level"].lower()}">Risk Level: <strong>{deanon["risk_level"]}</strong> (Score: {deanon["risk_score"]})</p>'
                
                if deanon.get('issues'):
                    deanon_html += '<table><tr><th>Severity</th><th>Type</th><th>Description</th></tr>'
                    for issue in deanon['issues'][:10]:
                        severity_class = issue['severity'].lower()
                        deanon_html += f'<tr><td><span class="{severity_class}">{escape(str(issue["severity"]))}</span></td><td>{escape(str(issue["type"]))}</td><td>{escape(str(issue["description"]))}</td></tr>'
                    deanon_html += '</table>'
                
                deanon_html += '</div>'
                sections_html.append(deanon_html)
        
        open_ports = len(scan_data.get('open_ports', []))
        total_vulns = scan_data.get('vulnerabilities', {}).get('total_found', 0)
        risk_level = deanon_section.get('risk_level', 'UNKNOWN') if isinstance(deanon_section, dict) else 'UNKNOWN'
        risk_class = risk_level.lower() if risk_level != 'UNKNOWN' else ''
        
        html = self.template.format(
            target=escape(str(target)),
            scan_date=escape(str(scan_data.get('start_time', datetime.now().isoformat()))),
            duration=scan_data.get('elapsed', 0),
            open_ports=open_ports,
            ports_scanned=scan_data.get('ports_scanned', 0),
            total_vulns=total_vulns,
            risk_level=risk_level,
            risk_class=risk_class,
            sections=''.join(sections_html)
        )
        
        return html
