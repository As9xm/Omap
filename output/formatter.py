import json
from xml.sax.saxutils import escape
from colorama import Fore, Style
from data.common_ports import PORT_SERVICE_MAP

class Formatter:
    def __init__(self, output_format='console', verbosity=0):
        self.output_format = output_format
        self.verbosity = verbosity
    
    def format_scan_header(self, target, total_ports, scan_mode):
        if self.output_format == 'console':
            header = f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n"
            header += f"{Fore.GREEN}Target:{Style.RESET_ALL} {target}\n"
            header += f"{Fore.GREEN}Total Ports:{Style.RESET_ALL} {total_ports}\n"
            header += f"{Fore.GREEN}Scan Mode:{Style.RESET_ALL} {scan_mode}\n"
            header += f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n"
            return header
        return ""
    
    def format_progress(self, current, total, port, is_open):
        if self.output_format == 'console' and self.verbosity >= 1:
            percentage = (current / total) * 100
            status = f"{Fore.GREEN}OPEN{Style.RESET_ALL}" if is_open else f"{Fore.RED}CLOSED{Style.RESET_ALL}"
            return f"\r[{current}/{total}] ({percentage:.1f}%) Port {port}: {status}"
        return ""
    
    def format_open_port(self, port, service_info=None):
        if self.output_format == 'console':
            service_name = PORT_SERVICE_MAP.get(port, 'unknown')
            
            if service_info:
                if service_info.get('service'):
                    service_name = service_info['service']
                version = service_info.get('version', '')
                banner = service_info.get('banner', '')
                
                output = f"{Fore.GREEN}{port:5d}/tcp{Style.RESET_ALL}  "
                output += f"{Fore.YELLOW}open{Style.RESET_ALL}  "
                output += f"{service_name}"
                
                if version and version != 'unknown':
                    output += f" {Fore.CYAN}{version}{Style.RESET_ALL}"
                
                if self.verbosity >= 2 and banner:
                    output += f"\n         {Fore.WHITE}Banner: {banner[:80]}{Style.RESET_ALL}"
                
                return output + "\n"
            else:
                return f"{Fore.GREEN}{port:5d}/tcp{Style.RESET_ALL}  {Fore.YELLOW}open{Style.RESET_ALL}  {service_name}\n"
        
        return ""
    
    def format_results_summary(self, open_ports, total_scanned, elapsed_time):
        if self.output_format == 'console':
            summary = f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n"
            summary += f"{Fore.GREEN}Scan Complete{Style.RESET_ALL}\n"
            summary += f"Open ports: {Fore.YELLOW}{len(open_ports)}{Style.RESET_ALL}/{total_scanned}\n"
            summary += f"Time elapsed: {Fore.YELLOW}{elapsed_time:.2f}s{Style.RESET_ALL}\n"
            summary += f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n"
            return summary
        return ""
    
    def format_json(self, data):
        return json.dumps(data, indent=2)
    
    def format_xml(self, target, ports_data, scan_info):
        xml = '<?xml version="1.0" encoding="UTF-8"?>\n'
        xml += '<!DOCTYPE nmaprun>\n'
        xml += f'<scanrun scanner="tor-network-scanner" start="{escape(str(scan_info.get("start_time", "")))}">\n'
        xml += f'  <scaninfo type="connect" protocol="tcp" />\n'
        xml += f'  <host>\n'
        xml += f'    <address addr="{escape(str(target))}" addrtype="onion"/>\n'
        xml += f'    <ports>\n'
        
        for port_data in ports_data:
            port = port_data['port']
            state = port_data.get('state', 'open')
            service = port_data.get('service', 'unknown')
            version = port_data.get('version', '')
            
            xml += f'      <port protocol="tcp" portid="{port}">\n'
            xml += f'        <state state="{escape(str(state))}"/>\n'
            xml += f'        <service name="{escape(str(service))}"'
            if version:
                xml += f' version="{escape(str(version))}"'
            xml += '/>\n'
            xml += f'      </port>\n'
        
        xml += f'    </ports>\n'
        xml += f'  </host>\n'
        xml += f'  <runstats>\n'
        xml += f'    <finished time="{escape(str(scan_info.get("end_time", "")))}" elapsed="{scan_info.get("elapsed", 0)}"/>\n'
        xml += f'  </runstats>\n'
        xml += f'</scanrun>\n'
        
        return xml
    
    def format_text(self, target, ports_data):
        text = f"Scan report for {target}\n\n"
        text += "PORT      STATE  SERVICE\n"
        
        for port_data in ports_data:
            port = port_data['port']
            service = port_data.get('service', PORT_SERVICE_MAP.get(port, 'unknown'))
            version = port_data.get('version', '')
            
            text += f"{port:5d}/tcp open   {service}"
            if version and version != 'unknown':
                text += f" {version}"
            text += "\n"
        
        return text

    def flatten_findings(self, target, scan_data):
        rows = []

        for result in scan_data.get('results', []):
            if result.get('state') == 'open':
                rows.append({
                    'target': target,
                    'type': 'open_port',
                    'severity': 'INFO',
                    'detail': result.get('service') or 'unknown',
                    'value': f"{result['port']}/tcp",
                })

        vulns = scan_data.get('vulnerabilities')
        if isinstance(vulns, dict):
            for vuln in vulns.get('vulnerabilities', []):
                rows.append({
                    'target': target,
                    'type': 'vulnerability',
                    'severity': vuln.get('severity', 'LOW'),
                    'detail': vuln.get('type', ''),
                    'value': vuln.get('path', ''),
                })

        deanon = scan_data.get('deanon')
        if isinstance(deanon, dict):
            for port_result in deanon.values():
                if isinstance(port_result, dict) and 'issues' in port_result:
                    for issue in port_result['issues']:
                        rows.append({
                            'target': target,
                            'type': 'deanon',
                            'severity': issue.get('severity', 'LOW'),
                            'detail': issue.get('description', ''),
                            'value': issue.get('value', ''),
                        })

        dir_brute = scan_data.get('dir_brute')
        if isinstance(dir_brute, dict):
            for port_result in dir_brute.values():
                if isinstance(port_result, dict):
                    for item in port_result.get('found', []):
                        rows.append({
                            'target': target,
                            'type': 'dir_brute',
                            'severity': 'INFO',
                            'detail': f"status {item.get('status')}",
                            'value': item.get('path', ''),
                        })

        crawl = scan_data.get('crawl')
        if isinstance(crawl, dict):
            for port_result in crawl.values():
                if isinstance(port_result, dict):
                    for issue in port_result.get('dead_links', []):
                        rows.append({
                            'target': target,
                            'type': 'dead_link',
                            'severity': 'LOW',
                            'detail': 'dead link',
                            'value': issue,
                        })

        return rows

    def format_csv(self, target, scan_data):
        import csv
        import io

        rows = self.flatten_findings(target, scan_data)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=['target', 'type', 'severity', 'detail', 'value'])
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        return buffer.getvalue()
