import re
from urllib.parse import urlparse

class DeanonDetector:
    def __init__(self, connector, logger=None):
        self.connector = connector
        self.logger = logger
    
    def fetch_page(self, host, port, path='/', timeout=15):
        try:
            sock = self.connector.create_connection(host, port, timeout=timeout)
            sock.settimeout(timeout)
            
            request = f"GET {path} HTTP/1.1\r\n"
            request += f"Host: {host}\r\n"
            request += "User-Agent: Mozilla/5.0\r\n"
            request += "Connection: close\r\n\r\n"
            
            sock.sendall(request.encode())
            
            response = b''
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                response += chunk
                if len(response) > 300000:
                    break
            
            sock.close()
            return response
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Error fetching page: {e}")
            return None
    
    def parse_headers(self, response):
        if not response:
            return {}
        
        try:
            header_end = response.find(b'\r\n\r\n')
            if header_end == -1:
                return {}
            
            header_section = response[:header_end].decode('utf-8', errors='ignore')
            lines = header_section.split('\r\n')
            
            headers = {}
            for line in lines[1:]:
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            
            return headers
        except Exception:
            return {}
    
    def extract_body(self, response):
        if not response:
            return ''
        
        try:
            body_start = response.find(b'\r\n\r\n')
            if body_start != -1:
                body = response[body_start + 4:].decode('utf-8', errors='ignore')
                return body
        except Exception:
            pass
        return ''
    
    def detect_misconfigured_headers(self, headers):
        issues = []
        
        leak_headers = ['X-Real-IP', 'X-Forwarded-For', 'X-Originating-IP', 'Via', 'X-Forwarded-Host']
        
        for header in leak_headers:
            if header in headers or header.lower() in {k.lower(): k for k in headers.keys()}:
                actual_key = next((k for k in headers.keys() if k.lower() == header.lower()), header)
                value = headers.get(actual_key, '')
                issues.append({
                    'type': 'header_leak',
                    'severity': 'HIGH',
                    'header': actual_key,
                    'value': value,
                    'description': f'Header {actual_key} may leak server information'
                })
        
        if 'Server' in headers:
            server = headers['Server']
            if any(keyword in server.lower() for keyword in ['microsoft', 'apache', 'nginx', 'iis']):
                if '/' in server:
                    issues.append({
                        'type': 'server_version_leak',
                        'severity': 'MEDIUM',
                        'header': 'Server',
                        'value': server,
                        'description': 'Server version information exposed'
                    })
        
        if 'X-Powered-By' in headers:
            issues.append({
                'type': 'tech_leak',
                'severity': 'LOW',
                'header': 'X-Powered-By',
                'value': headers['X-Powered-By'],
                'description': 'Technology stack exposed via X-Powered-By'
            })
        
        return issues
    
    def detect_ip_leaks(self, body):
        issues = []
        
        ipv4_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        
        ipv4_matches = re.findall(ipv4_pattern, body)
        
        private_ranges = [
            r'^10\.',
            r'^172\.(1[6-9]|2[0-9]|3[01])\.',
            r'^192\.168\.',
            r'^127\.',
            r'^0\.0\.0\.0$',
            r'^255\.255\.255\.255$'
        ]
        
        leaked_ips = []
        for ip in ipv4_matches:
            is_private = False
            for pattern in private_ranges:
                if re.match(pattern, ip):
                    is_private = True
                    break
            
            if not is_private and ip not in leaked_ips:
                leaked_ips.append(ip)
        
        for ip in leaked_ips:
            issues.append({
                'type': 'ip_leak',
                'severity': 'CRITICAL',
                'value': ip,
                'description': f'Public IP address {ip} found in page content'
            })
        
        return issues
    
    def detect_email_leaks(self, body):
        issues = []
        
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        
        emails = re.findall(email_pattern, body)
        
        unique_emails = list(set(emails))
        
        for email in unique_emails:
            issues.append({
                'type': 'email_leak',
                'severity': 'MEDIUM',
                'value': email,
                'description': f'Email address {email} exposed in content'
            })
        
        return issues
    
    def detect_absolute_urls(self, body):
        issues = []
        
        url_pattern = r'https?://[^\s<>"\']+|//[^\s<>"\']+'
        
        urls = re.findall(url_pattern, body)
        
        clearnet_urls = []
        for url in urls:
            parsed = urlparse(url if url.startswith('http') else 'http:' + url)
            
            if parsed.netloc and not parsed.netloc.endswith('.onion'):
                if parsed.netloc not in clearnet_urls:
                    clearnet_urls.append(parsed.netloc)
        
        for domain in clearnet_urls:
            issues.append({
                'type': 'absolute_url_leak',
                'severity': 'MEDIUM',
                'value': domain,
                'description': f'Absolute clearnet URL referencing {domain}'
            })
        
        return issues
    
    def detect_external_resources(self, body):
        issues = []
        
        script_pattern = r'<script[^>]+src=["\']([^"\']+)["\']'
        link_pattern = r'<link[^>]+href=["\']([^"\']+)["\']'
        img_pattern = r'<img[^>]+src=["\']([^"\']+)["\']'
        
        scripts = re.findall(script_pattern, body, re.IGNORECASE)
        links = re.findall(link_pattern, body, re.IGNORECASE)
        images = re.findall(img_pattern, body, re.IGNORECASE)
        
        all_resources = scripts + links + images
        
        external_resources = []
        for resource in all_resources:
            if resource.startswith('http://') or resource.startswith('https://') or resource.startswith('//'):
                parsed = urlparse(resource if resource.startswith('http') else 'http:' + resource)
                
                if parsed.netloc and not parsed.netloc.endswith('.onion'):
                    if parsed.netloc not in external_resources:
                        external_resources.append((parsed.netloc, resource))
        
        for domain, url in external_resources:
            resource_type = 'script' if url in scripts else 'stylesheet' if url in links else 'image'
            
            issues.append({
                'type': 'external_resource',
                'severity': 'HIGH',
                'value': url,
                'resource_type': resource_type,
                'domain': domain,
                'description': f'External {resource_type} loaded from {domain} (deanonymization risk!)'
            })
        
        return issues
    
    def analyze(self, host, port=80):
        if self.logger:
            self.logger.debug(f"Analyzing deanonymization indicators for {host}:{port}")
        
        response = self.fetch_page(host, port)
        
        if not response:
            return {'error': 'Failed to fetch page'}
        
        headers = self.parse_headers(response)
        body = self.extract_body(response)
        
        all_issues = []
        
        all_issues.extend(self.detect_misconfigured_headers(headers))
        
        all_issues.extend(self.detect_ip_leaks(body))
        
        all_issues.extend(self.detect_email_leaks(body))
        
        all_issues.extend(self.detect_absolute_urls(body))
        
        all_issues.extend(self.detect_external_resources(body))
        
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for issue in all_issues:
            severity = issue.get('severity', 'LOW')
            severity_counts[severity] += 1
        
        risk_score = (
            severity_counts['CRITICAL'] * 10 +
            severity_counts['HIGH'] * 5 +
            severity_counts['MEDIUM'] * 2 +
            severity_counts['LOW'] * 1
        )
        
        return {
            'issues': all_issues,
            'total_issues': len(all_issues),
            'severity_counts': severity_counts,
            'risk_score': risk_score,
            'risk_level': self.calculate_risk_level(risk_score)
        }
    
    def calculate_risk_level(self, score):
        if score >= 50:
            return 'CRITICAL'
        elif score >= 20:
            return 'HIGH'
        elif score >= 10:
            return 'MEDIUM'
        elif score > 0:
            return 'LOW'
        else:
            return 'NONE'
