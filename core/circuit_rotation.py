import socket
import time

class CircuitRotator:
    def __init__(self, control_host='127.0.0.1', control_port=9051, logger=None):
        self.control_host = control_host
        self.control_port = control_port
        self.logger = logger
        self.rotation_count = 0
        self.last_rotation = 0
    
    def connect_control_port(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.control_host, self.control_port))
            return sock
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Cannot connect to Tor control port: {e}")
            return None
    
    def authenticate(self, sock, password=None):
        try:
            if password:
                auth_cmd = f'AUTHENTICATE "{password}"\r\n'
            else:
                auth_cmd = 'AUTHENTICATE\r\n'
            
            sock.sendall(auth_cmd.encode())
            response = sock.recv(1024).decode('utf-8')
            
            return '250 OK' in response
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Authentication failed: {e}")
            return False
    
    def send_signal(self, sock, signal='NEWNYM'):
        try:
            command = f'SIGNAL {signal}\r\n'
            sock.sendall(command.encode())
            response = sock.recv(1024).decode('utf-8')
            
            return '250 OK' in response
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Signal failed: {e}")
            return False
    
    def rotate_circuit(self, password=None, min_interval=10):
        current_time = time.time()
        if current_time - self.last_rotation < min_interval:
            if self.logger:
                self.logger.debug(f"Circuit rotation skipped (too soon, wait {min_interval}s)")
            return False
        
        sock = self.connect_control_port()
        if not sock:
            if self.logger:
                self.logger.warning("Tor control port not available (run Tor with ControlPort 9051)")
            return False
        
        try:
            if not self.authenticate(sock, password):
                if self.logger:
                    self.logger.warning("Tor control authentication failed")
                return False
            
            if self.send_signal(sock, 'NEWNYM'):
                self.rotation_count += 1
                self.last_rotation = current_time
                
                if self.logger:
                    self.logger.success(f"✓ Tor circuit rotated (#{self.rotation_count})")
                
                time.sleep(1)
                
                return True
            else:
                if self.logger:
                    self.logger.warning("Circuit rotation command failed")
                return False
        
        finally:
            sock.close()
    
    def rotate_if_needed(self, ports_scanned, rotation_interval=50, password=None):
        if ports_scanned > 0 and ports_scanned % rotation_interval == 0:
            if self.logger:
                self.logger.info(f"Rotating Tor circuit after {ports_scanned} ports...")
            
            return self.rotate_circuit(password=password)
        
        return False
    
    def get_stats(self):
        return {
            'total_rotations': self.rotation_count,
            'last_rotation_ago': int(time.time() - self.last_rotation) if self.last_rotation > 0 else 0
        }
