import re
import time

class OSFingerprinter:
    def __init__(self, logger=None):
        self.logger = logger
        self.fingerprints = []
    
    def analyze_banner_patterns(self, banners):
        os_hints = {
            'Linux': 0,
            'Windows': 0,
            'BSD': 0,
            'Unix': 0
        }
        
        for port, banner in banners.items():
            if not banner:
                continue
            
            banner_str = banner.decode('utf-8', errors='ignore') if isinstance(banner, bytes) else banner
            
            if re.search(r'Ubuntu|Debian|CentOS|RedHat|Fedora|Linux', banner_str, re.IGNORECASE):
                os_hints['Linux'] += 3
            
            if re.search(r'Microsoft|Windows|Win32|ESMTP MAIL', banner_str, re.IGNORECASE):
                os_hints['Windows'] += 3
            
            if re.search(r'FreeBSD|OpenBSD|NetBSD|DragonFly', banner_str, re.IGNORECASE):
                os_hints['BSD'] += 3
            
            if re.search(r'Unix|Solaris|AIX|HP-UX', banner_str, re.IGNORECASE):
                os_hints['Unix'] += 2
            
            if 'OpenSSH' in banner_str:
                os_hints['Linux'] += 1
                os_hints['BSD'] += 1
            
            if 'Apache' in banner_str and 'Unix' in banner_str:
                os_hints['Linux'] += 1
            
            if 'IIS' in banner_str:
                os_hints['Windows'] += 4
        
        return os_hints
    
    def analyze_tcp_timing(self, timing_data):
        if not timing_data:
            return None
        
        avg_rtt = sum(timing_data) / len(timing_data)
        variance = sum((x - avg_rtt) ** 2 for x in timing_data) / len(timing_data)
        
        if variance < 5 and avg_rtt < 100:
            return {'hint': 'Linux', 'confidence': 0.6, 'reason': 'Low variance, fast response'}
        elif variance > 50:
            return {'hint': 'Windows', 'confidence': 0.5, 'reason': 'High variance in timing'}
        
        return None
    
    def detect_service_patterns(self, open_ports):
        patterns = {
            'Linux': [22, 80, 443],
            'Windows': [135, 139, 445, 3389],
            'BSD': [22, 80],
        }
        
        scores = {'Linux': 0, 'Windows': 0, 'BSD': 0}
        
        for os_type, typical_ports in patterns.items():
            matches = len(set(open_ports) & set(typical_ports))
            scores[os_type] += matches * 2
        
        if 3389 in open_ports:
            scores['Windows'] += 5
        
        if 22 in open_ports and 80 in open_ports and 445 not in open_ports:
            scores['Linux'] += 3
        
        return scores
    
    def fingerprint(self, open_ports, banners, timing_data=None):
        banner_hints = self.analyze_banner_patterns(banners)
        port_hints = self.detect_service_patterns(open_ports)
        
        combined_scores = {}
        for os_type in banner_hints:
            combined_scores[os_type] = banner_hints.get(os_type, 0) + port_hints.get(os_type, 0)
        
        if timing_data:
            timing_result = self.analyze_tcp_timing(timing_data)
            if timing_result:
                combined_scores[timing_result['hint']] = combined_scores.get(timing_result['hint'], 0) + 2
        
        if not any(combined_scores.values()):
            return {
                'os': 'Unknown',
                'confidence': 0.0,
                'details': 'Insufficient data for OS detection'
            }
        
        max_os = max(combined_scores, key=combined_scores.get)
        max_score = combined_scores[max_os]
        total_score = sum(combined_scores.values())
        
        confidence = min(max_score / (total_score or 1), 1.0)
        
        details = []
        if banner_hints.get(max_os, 0) > 0:
            details.append(f"Banner analysis suggests {max_os}")
        if port_hints.get(max_os, 0) > 0:
            details.append(f"Port pattern matches {max_os}")
        
        return {
            'os': max_os,
            'confidence': round(confidence, 2),
            'details': '; '.join(details) if details else 'Limited indicators',
            'all_scores': combined_scores
        }
