import socket
from core.tor_connector import TorConnector
from data.service_signatures import identify_service
from utils.logger import Logger

class ServiceDetector:
    def __init__(self, connector, logger=None):
        self.connector = connector
        self.logger = logger or Logger()
    
    def grab_banner(self, host, port, timeout=5):
        try:
            sock = self.connector.create_connection(host, port, timeout=timeout)
            
            banner = None
            
            if port in [80, 443, 8000, 8080, 8443, 8888]:
                request = b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n"
                sock.sendall(request)
                banner = sock.recv(1024)
            
            elif port in [22, 2222]:
                banner = sock.recv(1024)
            
            elif port == 21:
                banner = sock.recv(1024)
            
            elif port in [25, 587, 465]:
                banner = sock.recv(1024)
            
            elif port in [110, 995]:
                banner = sock.recv(1024)
            
            elif port in [143, 993]:
                banner = sock.recv(1024)
            
            elif port in [6667, 6697]:
                banner = sock.recv(1024)
            
            elif port in [5222, 5269]:
                banner = sock.recv(1024)
            
            else:
                try:
                    banner = sock.recv(1024)
                except socket.timeout:
                    pass
            
            sock.close()
            return banner
        
        except socket.timeout:
            self.logger.debug(f"Timeout grabbing banner from {host}:{port}")
            return None
        except Exception as e:
            self.logger.debug(f"Error grabbing banner from {host}:{port}: {e}")
            return None
    
    def detect_service(self, host, port, timeout=5):
        banner = self.grab_banner(host, port, timeout)
        
        if banner:
            service_name, version = identify_service(banner, port)
            banner_str = banner.decode('utf-8', errors='ignore').strip()[:100]
            
            return {
                'port': port,
                'state': 'open',
                'service': service_name,
                'version': version,
                'banner': banner_str
            }
        else:
            return {
                'port': port,
                'state': 'open',
                'service': None,
                'version': None,
                'banner': None
            }
    
    def detect_services(self, host, ports, progress_callback=None):
        results = []
        total = len(ports)
        
        for i, port in enumerate(ports, 1):
            result = self.detect_service(host, port)
            results.append(result)
            
            if progress_callback:
                progress_callback(i, total, port)
        
        return results
