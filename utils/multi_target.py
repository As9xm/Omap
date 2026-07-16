import json

class MultiTargetScanner:
    def __init__(self, scanner_func, logger=None):
        self.scanner_func = scanner_func
        self.logger = logger
        self.results = {}
    
    def scan_targets(self, targets, **kwargs):
        total = len(targets)
        
        for idx, target in enumerate(targets, 1):
            if self.logger:
                self.logger.info(f"Scanning target {idx}/{total}: {target}")
            
            try:
                result = self.scanner_func(target, **kwargs)
                self.results[target] = {
                    'success': True,
                    'data': result
                }
            except Exception as e:
                self.results[target] = {
                    'success': False,
                    'error': str(e)
                }
                if self.logger:
                    self.logger.error(f"Failed to scan {target}: {e}")
        
        return self.results
    
    def get_summary(self):
        successful = sum(1 for r in self.results.values() if r['success'])
        failed = len(self.results) - successful
        
        return {
            'total_targets': len(self.results),
            'successful': successful,
            'failed': failed,
            'success_rate': (successful / len(self.results) * 100) if self.results else 0
        }
    
    def export_consolidated(self):
        return {
            'summary': self.get_summary(),
            'results': self.results
        }

class ScanProfile:
    def __init__(self):
        self.profiles = {
            'quick': {
                'ports': 'top-100',
                'threads': 20,
                'service_detect': False,
                'adaptive': False
            },
            'standard': {
                'ports': 'top-100',
                'threads': 10,
                'service_detect': True,
                'os_detect': False,
                'adaptive': True
            },
            'full': {
                'ports': '1-1000',
                'threads': 10,
                'service_detect': True,
                'os_detect': True,
                'http_fingerprint': True,
                'metadata': True,
                'adaptive': True
            },
            'stealth': {
                'mode': 'stealth',
                'ports': 'top-50',
                'threads': 3,
                'service_detect': True,
                'rotate_circuit': 20,
                'adaptive': True
            },
            'deep': {
                'ports': '1-1000',
                'threads': 15,
                'service_detect': True,
                'os_detect': True,
                'http_fingerprint': True,
                'metadata': True,
                'crawl': True,
                'tls_fingerprint': True,
                'detect_clone': True,
                'check_deanon': True,
                'vuln_scan': True,
                'intelligence': True,
                'dir_brute': True,
                'adaptive': True,
                'rotate_circuit': 30
            }
        }
        self.aliases = {}
    
    def get_profile(self, name):
        normalized = self.aliases.get(name.lower(), name.lower())
        return self.profiles.get(normalized, {})
    
    def list_profiles(self):
        return list(self.profiles.keys())
    
    def save_custom_profile(self, name, options):
        self.profiles[name] = options
    
    def load_from_file(self, filepath):
        try:
            with open(filepath, 'r') as f:
                return json.load(f)
        except Exception as e:
            return {}
    
    def save_to_file(self, filepath, profile_name):
        try:
            profile = self.profiles.get(profile_name, {})
            with open(filepath, 'w') as f:
                json.dump(profile, f, indent=2)
            return True
        except Exception:
            return False
