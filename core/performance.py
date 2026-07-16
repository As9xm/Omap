import time
from collections import deque
from threading import Lock

class ConnectionPool:
    def __init__(self, connector, max_size=10, ttl=30):
        self.connector = connector
        self.max_size = max_size
        self.ttl = ttl
        self.pool = {}
        self.timestamps = {}
        self.lock = Lock()
    
    def get_connection(self, host, port, timeout=10):
        key = f"{host}:{port}"
        
        with self.lock:
            if key in self.pool and self.pool[key]:
                timestamp = self.timestamps[key]
                if time.time() - timestamp < self.ttl:
                    return self.pool[key].pop()
        
        return self.connector.create_connection(host, port, timeout)
    
    def return_connection(self, host, port, sock):
        key = f"{host}:{port}"
        
        with self.lock:
            if key not in self.pool:
                self.pool[key] = deque(maxlen=self.max_size)
                self.timestamps[key] = time.time()
            
            if len(self.pool[key]) < self.max_size:
                self.pool[key].append(sock)
                self.timestamps[key] = time.time()
            else:
                try:
                    sock.close()
                except Exception:
                    pass
    
    def cleanup_expired(self):
        current_time = time.time()
        
        with self.lock:
            expired_keys = []
            for key, timestamp in self.timestamps.items():
                if current_time - timestamp > self.ttl:
                    expired_keys.append(key)
            
            for key in expired_keys:
                if key in self.pool:
                    while self.pool[key]:
                        sock = self.pool[key].pop()
                        try:
                            sock.close()
                        except Exception:
                            pass
                    del self.pool[key]
                    del self.timestamps[key]

class ResponseCache:
    def __init__(self, max_size=100, ttl=300):
        self.cache = {}
        self.timestamps = {}
        self.max_size = max_size
        self.ttl = ttl
        self.lock = Lock()
    
    def get(self, key):
        with self.lock:
            if key in self.cache:
                timestamp = self.timestamps[key]
                if time.time() - timestamp < self.ttl:
                    return self.cache[key]
                else:
                    del self.cache[key]
                    del self.timestamps[key]
        return None
    
    def set(self, key, value):
        with self.lock:
            if len(self.cache) >= self.max_size:
                oldest_key = min(self.timestamps, key=self.timestamps.get)
                del self.cache[oldest_key]
                del self.timestamps[oldest_key]
            
            self.cache[key] = value
            self.timestamps[key] = time.time()
    
    def clear(self):
        with self.lock:
            self.cache.clear()
            self.timestamps.clear()
