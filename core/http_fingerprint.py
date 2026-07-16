import re
from core.tor_connector import TorConnector

class HTTPFingerprinter:
    def __init__(self, connector, logger=None):
        self.connector = connector
        self.logger = logger
        
        self.security_headers = [
            'Strict-Transport-Security',
            'Content-Security-Policy',
            'X-Frame-Options',
            'X-Content-Type-Options',
            'X-XSS-Protection',
            'Referrer-Policy',
            'Permissions-Policy'
        ]
        
        self.common_paths = [
            '/admin', '/login', '/api', '/robots.txt',
            '/sitemap.xml', '/.git/config', '/.env',
            '/wp-admin', '/phpmyadmin', '/console'
        ]
    
    def send_http_request(self, host, port, method='GET', path='/', headers=None, timeout=10):
        try:
            sock = self.connector.create_connection(host, port, timeout=timeout)
            sock.settimeout(timeout)
            
            request = f"{method} {path} HTTP/1.1\r\n"
            request += f"Host: {host}\r\n"
            
            if headers:
                for key, value in headers.items():
                    request += f"{key}: {value}\r\n"
            else:
                request += "User-Agent: Mozilla/5.0\r\n"
            
            request += "Connection: close\r\n\r\n"
            
            sock.sendall(request.encode())
            
            response = b''
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if len(response) > 50000:
                    break
            
            sock.close()
            return response
        except Exception as e:
            if self.logger:
                self.logger.debug(f"HTTP request error for {path}: {e}")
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
    
    def detect_security_headers(self, host, port=80):
        response = self.send_http_request(host, port, 'GET', '/')
        
        if not response:
            return None
        
        headers = self.parse_headers(response)
        
        detected = {}
        for sec_header in self.security_headers:
            if sec_header in headers or sec_header.lower() in {k.lower(): k for k in headers.keys()}:
                actual_key = next((k for k in headers.keys() if k.lower() == sec_header.lower()), sec_header)
                detected[sec_header] = headers.get(actual_key, 'Present')
        
        security_score = len(detected) / len(self.security_headers) * 100
        
        return {
            'headers': detected,
            'security_score': round(security_score, 1),
            'total_found': len(detected)
        }
    
    def probe_endpoints(self, host, port=80):
        results = {}
        
        for path in self.common_paths:
            response = self.send_http_request(host, port, 'HEAD', path, timeout=5)
            
            if not response:
                results[path] = {'status': 'timeout', 'accessible': False}
                continue
            
            status_line = response.split(b'\r\n')[0].decode('utf-8', errors='ignore')
            
            if '200' in status_line:
                results[path] = {'status': '200 OK', 'accessible': True}
            elif '301' in status_line or '302' in status_line:
                results[path] = {'status': 'Redirect', 'accessible': True}
            elif '401' in status_line:
                results[path] = {'status': '401 Auth Required', 'accessible': True}
            elif '403' in status_line:
                results[path] = {'status': '403 Forbidden', 'accessible': True}
            elif '404' in status_line:
                results[path] = {'status': '404 Not Found', 'accessible': False}
            else:
                results[path] = {'status': status_line[:30], 'accessible': False}
        
        accessible = [p for p, r in results.items() if r['accessible']]
        
        return {
            'endpoints': results,
            'accessible_count': len(accessible),
            'interesting_paths': accessible
        }
    
    def detect_tech_stack_advanced(self, host, port=80):
        response = self.send_http_request(host, port, 'GET', '/')
        
        if not response:
            return None
        
        headers = self.parse_headers(response)
        body_start = response.find(b'\r\n\r\n')
        body = response[body_start + 4:].decode('utf-8', errors='ignore') if body_start != -1 else ''
        
        stack = {
            'server': headers.get('Server', 'Unknown'),
            'powered_by': headers.get('X-Powered-By', 'Unknown'),
            'framework': [],
            'language': None,
            'cms': None
        }
        
        if 'PHP' in headers.get('X-Powered-By', ''):
            stack['language'] = 'PHP'
        elif '.aspx' in body.lower() or 'asp.net' in body.lower():
            stack['language'] = 'ASP.NET'
        elif 'python' in headers.get('Server', '').lower():
            stack['language'] = 'Python'
        
        framework_patterns = {
            'Django': r'csrfmiddlewaretoken|django',
            'Flask': r'flask|werkzeug',
            'Express': r'express|x-powered-by.*express',
            'Laravel': r'laravel|laravel_session',
            'Rails': r'rails|x-powered-by.*rails'
        }
        
        for framework, pattern in framework_patterns.items():
            if re.search(pattern, body, re.IGNORECASE) or re.search(pattern, str(headers), re.IGNORECASE):
                stack['framework'].append(framework)
        
        if 'wp-content' in body or 'wordpress' in body.lower():
            stack['cms'] = 'WordPress'
        elif 'drupal' in body.lower():
            stack['cms'] = 'Drupal'
        elif 'joomla' in body.lower():
            stack['cms'] = 'Joomla'
        
        return stack
    
    def fingerprint(self, host, port=80):
        results = {
            'security_headers': None,
            'endpoints': None,
            'tech_stack': None
        }
        
        if self.logger:
            self.logger.debug(f"HTTP fingerprinting {host}:{port}")
        
        results['security_headers'] = self.detect_security_headers(host, port)
        results['endpoints'] = self.probe_endpoints(host, port)
        results['tech_stack'] = self.detect_tech_stack_advanced(host, port)
        
        return results
