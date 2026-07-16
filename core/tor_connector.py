import socket
import socks
from config.settings import DEFAULT_SOCKS_HOST, DEFAULT_SOCKS_PORT, DEFAULT_TIMEOUT

class TorConnector:
    def __init__(self, socks_host=DEFAULT_SOCKS_HOST, socks_port=DEFAULT_SOCKS_PORT, timeout=DEFAULT_TIMEOUT):
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.timeout = timeout
    
    def test_connection(self):
        try:
            test_socket = socks.socksocket()
            test_socket.set_proxy(socks.SOCKS5, self.socks_host, self.socks_port)
            test_socket.settimeout(5)
            test_socket.connect(('check.torproject.org', 80))
            test_socket.close()
            return True
        except Exception:
            return False
    
    def create_connection(self, host, port, timeout=None):
        if timeout is None:
            timeout = self.timeout
        
        try:
            sock = socks.socksocket()
            sock.set_proxy(socks.SOCKS5, self.socks_host, self.socks_port)
            sock.settimeout(timeout)
            sock.connect((host, port))
            return sock
        except socks.ProxyConnectionError:
            raise ConnectionError(f"Cannot connect to SOCKS proxy at {self.socks_host}:{self.socks_port}")
        except socks.GeneralProxyError as e:
            raise ConnectionError(f"SOCKS proxy error: {e}")
        except socket.timeout:
            raise TimeoutError(f"Connection timeout to {host}:{port}")
        except socket.error as e:
            raise ConnectionError(f"Socket error: {e}")
    
    def test_port(self, host, port, timeout=None):
        try:
            sock = self.create_connection(host, port, timeout)
            sock.close()
            return True
        except (ConnectionError, TimeoutError, OSError):
            return False
