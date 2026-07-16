import time
import random
from concurrent.futures import ThreadPoolExecutor, as_completed

import socks

class PortScanner:
    def __init__(self, connector, logger=None, mode='normal', max_threads=None, adaptive=None):
        self.connector = connector
        self.logger = logger
        self.mode = mode
        self.adaptive = adaptive
        
        from core.performance import ConnectionPool
        self.pool = ConnectionPool(connector, max_size=20, ttl=60)
        
        if mode == 'stealth':
            self.max_threads = max_threads if max_threads else 3
            self.timeout = 15
            self.connection_delay = (0.5, 2.0)
            self.randomize_ports = True
        elif mode == 'aggressive':
            self.max_threads = max_threads if max_threads else 50
            self.timeout = 5
            self.connection_delay = (0, 0.1)
            self.randomize_ports = False
        else:
            self.max_threads = max_threads if max_threads else 10
            self.timeout = 10
            self.connection_delay = (0.1, 0.5)
            self.randomize_ports = False
    
    def scan_single_port(self, host, port):
        if self.adaptive:
            delay = self.adaptive.get_current_delay()
        else:
            delay = random.uniform(*self.connection_delay) if isinstance(self.connection_delay, tuple) else self.connection_delay
        if delay > 0:
            time.sleep(delay)

        start = time.time()
        rate_limited = False
        try:
            is_open = self.connector.test_port(host, port, timeout=self.timeout)
            if self.adaptive:
                self.adaptive.record_response(time.time() - start, success=True)
            return port, is_open
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Error scanning port {port}: {e}")
            if self.adaptive:
                self.adaptive.record_response(time.time() - start, success=False)
                if self.adaptive.should_back_off():
                    rate_limited = True
            if rate_limited and self.logger:
                self.logger.warning("Possible rate limiting detected - backing off")
            return port, False
    
    def scan_ports(self, host, ports, progress_callback=None):
        if self.randomize_ports:
            ports = random.sample(ports, len(ports))
        
        self.results = []
        open_ports = []
        
        total_ports = len(ports)
        scanned = 0
        
        if self.max_threads == 1:
            for port in ports:
                port_num, is_open = self.scan_single_port(host, port)
                scanned += 1
                if progress_callback:
                    progress_callback(scanned, total_ports, port_num, is_open)
                if is_open:
                    open_ports.append(port_num)
        else:
            with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
                future_to_port = {executor.submit(self.scan_single_port, host, port): port for port in ports}
                
                for future in as_completed(future_to_port):
                    port = future_to_port[future]
                    try:
                        port_num, is_open = future.result()
                        scanned += 1
                        if progress_callback:
                            progress_callback(scanned, total_ports, port_num, is_open)
                        if is_open:
                            open_ports.append(port_num)
                    except Exception as e:
                        if self.logger:
                            self.logger.debug(f"Exception scanning port {port}: {e}")
                        scanned += 1
        
        self.pool.cleanup_expired()
        
        return sorted(open_ports)
    
    def quick_scan(self, host, ports):
        open_ports = []
        for port in ports[:10]:
            try:
                if self.connector.test_port(host, port, timeout=3):
                    open_ports.append(port)
            except Exception:
                pass
        return open_ports
