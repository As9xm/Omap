import ssl
import socket
import hashlib
from datetime import datetime

class TLSFingerprinter:
    def __init__(self, connector, logger=None):
        self.connector = connector
        self.logger = logger
    
    def get_tls_info(self, host, port=443, timeout=10):
        try:
            sock = self.connector.create_connection(host, port, timeout=timeout)
            
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            ssl_sock = context.wrap_socket(sock, server_hostname=host)
            
            tls_info = {
                'version': ssl_sock.version(),
                'cipher': ssl_sock.cipher(),
                'compression': ssl_sock.compression(),
                'cert': None,
                'cert_fingerprint': None,
                'weak_crypto': []
            }
            
            try:
                cert_bin = ssl_sock.getpeercert(binary_form=True)
                cert = ssl_sock.getpeercert()
                
                if cert_bin:
                    tls_info['cert_fingerprint'] = hashlib.sha256(cert_bin).hexdigest()
                
                if cert:
                    tls_info['cert'] = {
                        'subject': dict(x[0] for x in cert.get('subject', [])),
                        'issuer': dict(x[0] for x in cert.get('issuer', [])),
                        'version': cert.get('version'),
                        'serialNumber': cert.get('serialNumber'),
                        'notBefore': cert.get('notBefore'),
                        'notAfter': cert.get('notAfter'),
                        'is_self_signed': self.is_self_signed(cert)
                    }
            except Exception as e:
                if self.logger:
                    self.logger.debug(f"Error getting certificate: {e}")
            
            if tls_info['version']:
                if 'TLSv1' in tls_info['version'] and 'TLSv1.2' not in tls_info['version'] and 'TLSv1.3' not in tls_info['version']:
                    tls_info['weak_crypto'].append(f"Weak TLS version: {tls_info['version']}")
            
            if tls_info['cipher']:
                cipher_name = tls_info['cipher'][0]
                
                weak_ciphers = ['RC4', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon']
                for weak in weak_ciphers:
                    if weak in cipher_name:
                        tls_info['weak_crypto'].append(f"Weak cipher: {cipher_name}")
                        break
            
            ssl_sock.close()
            return tls_info
        
        except ssl.SSLError as e:
            if self.logger:
                self.logger.debug(f"SSL error: {e}")
            return {'error': f'SSL Error: {str(e)}'}
        except Exception as e:
            if self.logger:
                self.logger.debug(f"TLS fingerprinting error: {e}")
            return {'error': str(e)}
    
    def is_self_signed(self, cert):
        try:
            subject = dict(x[0] for x in cert.get('subject', []))
            issuer = dict(x[0] for x in cert.get('issuer', []))
            
            return subject == issuer
        except Exception:
            return False
    
    def get_supported_ciphers(self, host, port=443, timeout=10):
        common_ciphers = [
            'ECDHE-RSA-AES256-GCM-SHA384',
            'ECDHE-RSA-AES128-GCM-SHA256',
            'ECDHE-RSA-AES256-SHA384',
            'ECDHE-RSA-AES128-SHA256',
            'AES256-GCM-SHA384',
            'AES128-GCM-SHA256',
            'AES256-SHA256',
            'AES128-SHA256',
            'DES-CBC3-SHA',
            'RC4-SHA',
            'RC4-MD5'
        ]
        
        supported = []
        
        for cipher in common_ciphers:
            try:
                sock = self.connector.create_connection(host, port, timeout=5)
                
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                context.set_ciphers(cipher)
                
                ssl_sock = context.wrap_socket(sock, server_hostname=host)
                supported.append(cipher)
                ssl_sock.close()
            except Exception:
                pass
        
        return supported
    
    def analyze_security(self, tls_info):
        security_score = 100
        issues = []
        
        if 'error' in tls_info:
            return {'score': 0, 'issues': ['TLS connection failed']}
        
        if tls_info.get('version'):
            if 'TLSv1.3' in tls_info['version']:
                pass
            elif 'TLSv1.2' in tls_info['version']:
                security_score -= 5
            else:
                security_score -= 30
                issues.append(f"Outdated TLS version: {tls_info['version']}")
        
        if tls_info.get('weak_crypto'):
            security_score -= 20 * len(tls_info['weak_crypto'])
            issues.extend(tls_info['weak_crypto'])
        
        if tls_info.get('cert'):
            if tls_info['cert'].get('is_self_signed'):
                security_score -= 15
                issues.append("Self-signed certificate detected")
            
            try:
                not_after = tls_info['cert'].get('notAfter')
                if not_after:
                    expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                    if expiry < datetime.now():
                        security_score -= 50
                        issues.append("Certificate expired!")
            except Exception:
                pass
        
        security_score = max(0, security_score)
        
        return {
            'score': security_score,
            'issues': issues,
            'grade': self.score_to_grade(security_score)
        }
    
    def score_to_grade(self, score):
        if score >= 90:
            return 'A'
        elif score >= 80:
            return 'B'
        elif score >= 70:
            return 'C'
        elif score >= 60:
            return 'D'
        else:
            return 'F'
    
    def fingerprint(self, host, port=443):
        if self.logger:
            self.logger.debug(f"TLS fingerprinting {host}:{port}")
        
        tls_info = self.get_tls_info(host, port)
        
        if 'error' not in tls_info:
            security = self.analyze_security(tls_info)
            tls_info['security'] = security
        
        return tls_info
