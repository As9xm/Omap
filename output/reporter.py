import time
import json
from datetime import datetime

class Reporter:
    """
    Accumulates scan results in ``scan_data``.

    Schema (keys are added by the matching feature in omap.py):
        target            str
        start_time        ISO timestamp
        end_time          ISO timestamp
        elapsed           seconds (float)
        ports_scanned     int
        open_ports        list[int]
        results           list[dict]  one per open port (port/state/service/version/banner)
        os_fingerprint    dict | None
        http_fingerprint  dict[port, ...] | None
        metadata          dict[port, ...] | None
        crawl             dict[port, ...] | None
        tls_fingerprint   dict[port, ...] | None
        clone_detection   dict[port, ...] | None
        deanon            dict[port, ...] | None
        vulnerabilities   dict (consolidated: total_found/severity_counts/vulnerabilities)
        intelligence      dict[port, ...] | None
        dir_brute         dict[port, ...] | None
    """

    def __init__(self):
        self.scan_data = {
            'target': None,
            'start_time': None,
            'end_time': None,
            'elapsed': 0,
            'ports_scanned': 0,
            'open_ports': [],
            'results': []
        }
    
    def start_scan(self, target, total_ports):
        self.scan_data['target'] = target
        self.scan_data['start_time'] = datetime.now().isoformat()
        self.scan_data['ports_scanned'] = total_ports
        self.start_timestamp = time.time()
    
    def end_scan(self):
        self.scan_data['end_time'] = datetime.now().isoformat()
        self.scan_data['elapsed'] = time.time() - self.start_timestamp
    
    def add_result(self, port_data):
        self.scan_data['results'].append(port_data)
        if port_data.get('state') == 'open':
            self.scan_data['open_ports'].append(port_data['port'])
    
    def add_results(self, results):
        for result in results:
            self.add_result(result)
    
    def get_summary(self):
        return {
            'target': self.scan_data['target'],
            'open_ports_count': len(self.scan_data['open_ports']),
            'total_scanned': self.scan_data['ports_scanned'],
            'elapsed_time': self.scan_data['elapsed']
        }
    
    def export_json(self):
        return json.dumps(self.scan_data, indent=2)
    
    def save_to_file(self, filename, content):
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(content)
            return True
        except Exception as e:
            print(f"Error saving to file: {e}")
            return False
