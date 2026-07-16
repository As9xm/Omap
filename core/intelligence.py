import re

class IntelligenceGatherer:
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
    
    def extract_pgp_keys(self, content):
        if not content:
            return []
        
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='ignore')
        
        pgp_pattern = r'-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----'
        keys = re.findall(pgp_pattern, content, re.DOTALL)
        
        pgp_fingerprint_pattern = r'([0-9A-F]{40})'
        fingerprints = re.findall(pgp_fingerprint_pattern, content)
        
        return {
            'full_keys': len(keys),
            'fingerprints': list(set(fingerprints))[:10]
        }
    
    def extract_crypto_addresses(self, content):
        if not content:
            return {}
        
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='ignore')
        
        bitcoin_pattern = r'\b(1[a-zA-Z0-9]{25,34}|3[a-zA-Z0-9]{25,34}|bc1[a-z0-9]{39,59})\b'
        ethereum_pattern = r'\b0x[a-fA-F0-9]{40}\b'
        monero_pattern = r'\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b'
        
        bitcoin = list(set(re.findall(bitcoin_pattern, content)))
        ethereum = list(set(re.findall(ethereum_pattern, content)))
        monero = list(set(re.findall(monero_pattern, content)))
        
        return {
            'bitcoin': bitcoin[:10],
            'ethereum': ethereum[:10],
            'monero': monero[:10],
            'total_found': len(bitcoin) + len(ethereum) + len(monero)
        }
    
    def extract_hidden_comments(self, content):
        if not content:
            return []
        
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='ignore')
        
        comment_pattern = r'<!--(.*?)-->'
        comments = re.findall(comment_pattern, content, re.DOTALL)
        
        interesting_comments = []
        keywords = ['password', 'admin', 'secret', 'key', 'token', 'api', 'todo', 'fix', 'bug', 'hack']
        
        for comment in comments:
            comment_lower = comment.lower().strip()
            if any(keyword in comment_lower for keyword in keywords):
                interesting_comments.append(comment.strip()[:200])
        
        return interesting_comments[:15]
    
    def detect_javascript_obfuscation(self, content):
        if not content:
            return {'obfuscated': False}
        
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='ignore')
        
        obfuscation_indicators = [
            r'eval\s*\(',
            r'atob\s*\(',
            r'fromCharCode',
            r'unescape\s*\(',
            r'\\x[0-9a-fA-F]{2}',
            r'_0x[0-9a-fA-F]{4,6}',
            r'\\u[0-9a-fA-F]{4}'
        ]
        
        detected = []
        for pattern in obfuscation_indicators:
            if re.search(pattern, content):
                detected.append(pattern)
        
        return {
            'obfuscated': len(detected) >= 2,
            'indicators': detected,
            'confidence': min(len(detected) * 20, 100)
        }
    
    def detect_hidden_data(self, content):
        if not content:
            return {}
        
        if isinstance(content, bytes):
            content = content.decode('utf-8', errors='ignore')
        
        hidden_data = {
            'data_uris': [],
            'base64_blobs': [],
            'hidden_inputs': []
        }
        
        data_uri_pattern = r'data:[^;]+;base64,([A-Za-z0-9+/=]+)'
        data_uris = re.findall(data_uri_pattern, content)
        hidden_data['data_uris'] = len(data_uris)
        
        large_base64_pattern = r'[A-Za-z0-9+/=]{100,}'
        base64_blobs = re.findall(large_base64_pattern, content)
        hidden_data['base64_blobs'] = len(base64_blobs)
        
        hidden_input_pattern = r'<input[^>]+type=["\']hidden["\'][^>]*value=["\']([^"\']+)["\']'
        hidden_inputs = re.findall(hidden_input_pattern, content, re.IGNORECASE)
        hidden_data['hidden_inputs'] = hidden_inputs[:10]
        
        return hidden_data
    
    def gather(self, host, port=80):
        if self.logger:
            self.logger.debug(f"Gathering intelligence from {host}:{port}")
        
        response = self.fetch_page(host, port)
        
        if not response:
            return {'error': 'Failed to fetch page'}
        
        results = {
            'pgp_keys': self.extract_pgp_keys(response),
            'crypto_addresses': self.extract_crypto_addresses(response),
            'hidden_comments': self.extract_hidden_comments(response),
            'js_obfuscation': self.detect_javascript_obfuscation(response),
            'hidden_data': self.detect_hidden_data(response)
        }
        
        return results
