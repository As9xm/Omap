import hashlib
import re
from core.tor_connector import TorConnector

class MetadataDetector:
    def __init__(self, connector, logger=None):
        self.connector = connector
        self.logger = logger
        
        self.known_favicons = {
            '3d2e51e8f1e6c8e8d3d0e1c8f6e6c8e8': 'WordPress',
            'e6c8d3d0e1c8f6e6c8e8d3d0e1c8f6e6': 'Drupal',
            'f6e6c8e8d3d0e1c8f6e6c8e8d3d0e1c8': 'Joomla',
        }
        
        self.tech_signatures = {
            'marketplace': ['cart', 'checkout', 'product', 'shop', 'buy'],
            'forum': ['thread', 'topic', 'post', 'forum', 'discussion'],
            'blog': ['blog', 'article', 'post', 'author', 'category'],
            'crypto': ['wallet', 'bitcoin', 'crypto', 'blockchain', 'mining'],
            'wiki': ['wiki', 'page', 'edit', 'history', 'article']
        }
    
    def fetch_http_content(self, host, port=80, path='/', timeout=10):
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
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if len(response) > 100000:
                    break
            
            sock.close()
            return response
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Error fetching {path}: {e}")
            return None
    
    def detect_favicon_hash(self, host, port=80):
        favicon = self.fetch_http_content(host, port, '/favicon.ico', timeout=5)
        
        if not favicon or len(favicon) < 100:
            return None
        
        try:
            body_start = favicon.find(b'\r\n\r\n')
            if body_start != -1:
                favicon_data = favicon[body_start + 4:]
            else:
                favicon_data = favicon
            
            if len(favicon_data) > 0:
                favicon_hash = hashlib.md5(favicon_data).hexdigest()
                return {
                    'hash': favicon_hash,
                    'match': self.known_favicons.get(favicon_hash, 'Unknown')
                }
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Error hashing favicon: {e}")
        
        return None
    
    def detect_tech_stack(self, host, port=80):
        content = self.fetch_http_content(host, port, '/', timeout=10)
        
        if not content:
            return None
        
        content_str = content.decode('utf-8', errors='ignore').lower()
        
        detected = {
            'headers': {},
            'technologies': [],
            'frameworks': []
        }
        
        header_end = content.find(b'\r\n\r\n')
        if header_end != -1:
            headers = content[:header_end].decode('utf-8', errors='ignore')
            
            if 'x-powered-by:' in headers.lower():
                match = re.search(r'x-powered-by:\s*([^\r\n]+)', headers, re.IGNORECASE)
                if match:
                    detected['headers']['X-Powered-By'] = match.group(1).strip()
            
            if 'server:' in headers.lower():
                match = re.search(r'server:\s*([^\r\n]+)', headers, re.IGNORECASE)
                if match:
                    detected['headers']['Server'] = match.group(1).strip()
        
        if 'wordpress' in content_str or 'wp-content' in content_str:
            detected['technologies'].append('WordPress')
        
        if 'drupal' in content_str or 'sites/default' in content_str:
            detected['technologies'].append('Drupal')
        
        if 'joomla' in content_str:
            detected['technologies'].append('Joomla')
        
        if 'react' in content_str or '__react' in content_str:
            detected['frameworks'].append('React')
        
        if 'vue' in content_str or 'vue.js' in content_str:
            detected['frameworks'].append('Vue.js')
        
        if 'angular' in content_str or 'ng-' in content_str:
            detected['frameworks'].append('Angular')
        
        return detected
    
    def classify_service(self, host, port=80):
        content = self.fetch_http_content(host, port, '/', timeout=10)
        
        if not content:
            return 'Unknown'
        
        content_str = content.decode('utf-8', errors='ignore').lower()
        
        scores = {service_type: 0 for service_type in self.tech_signatures}
        
        for service_type, keywords in self.tech_signatures.items():
            for keyword in keywords:
                count = content_str.count(keyword)
                scores[service_type] += count
        
        if not any(scores.values()):
            return 'Unknown'
        
        max_type = max(scores, key=scores.get)
        max_score = scores[max_type]
        
        if max_score >= 3:
            return max_type.capitalize()
        
        return 'Website'
    
    def detect_tor2web(self, host, port=80):
        content = self.fetch_http_content(host, port, '/', timeout=10)
        
        if not content:
            return False
        
        content_str = content.decode('utf-8', errors='ignore').lower()
        
        tor2web_indicators = ['tor2web', 'onion.to', 'onion.cab', 'onion.link']
        
        for indicator in tor2web_indicators:
            if indicator in content_str:
                return True
        
        return False
    
    def analyze(self, host, port=80):
        results = {
            'favicon': None,
            'tech_stack': None,
            'service_type': None,
            'tor2web_detected': False
        }
        
        if self.logger:
            self.logger.debug(f"Analyzing metadata for {host}:{port}")
        
        results['favicon'] = self.detect_favicon_hash(host, port)
        results['tech_stack'] = self.detect_tech_stack(host, port)
        results['service_type'] = self.classify_service(host, port)
        results['tor2web_detected'] = self.detect_tor2web(host, port)
        
        return results
