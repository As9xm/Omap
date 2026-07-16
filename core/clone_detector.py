import hashlib
import re
from difflib import SequenceMatcher

class CloneDetector:
    def __init__(self, connector, logger=None):
        self.connector = connector
        self.logger = logger
        
        self.known_sites = {}
    
    def fetch_page_content(self, host, port, path='/', timeout=15):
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
                if len(response) > 500000:
                    break
            
            sock.close()
            
            body_start = response.find(b'\r\n\r\n')
            if body_start != -1:
                body = response[body_start + 4:]
                return body
            return response
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Error fetching content: {e}")
            return None
    
    def compute_body_hash(self, content):
        if not content:
            return None
        
        if isinstance(content, str):
            content = content.encode('utf-8')
        
        return hashlib.sha256(content).hexdigest()
    
    def extract_structural_features(self, content):
        if not content:
            return {}
        
        try:
            if isinstance(content, bytes):
                content = content.decode('utf-8', errors='ignore')
        except Exception:
            return {}
        
        features = {
            'title': None,
            'form_count': 0,
            'link_count': 0,
            'script_count': 0,
            'meta_tags': [],
            'class_names': [],
            'id_names': []
        }
        
        title_match = re.search(r'<title>([^<]+)</title>', content, re.IGNORECASE)
        if title_match:
            features['title'] = title_match.group(1).strip()
        
        features['form_count'] = len(re.findall(r'<form', content, re.IGNORECASE))
        features['link_count'] = len(re.findall(r'<a\s+', content, re.IGNORECASE))
        features['script_count'] = len(re.findall(r'<script', content, re.IGNORECASE))
        
        meta_tags = re.findall(r'<meta\s+name=["\']([^"\']+)["\']', content, re.IGNORECASE)
        features['meta_tags'] = meta_tags
        
        class_names = re.findall(r'class=["\']([^"\']+)["\']', content, re.IGNORECASE)
        features['class_names'] = class_names[:20]
        
        id_names = re.findall(r'id=["\']([^"\']+)["\']', content, re.IGNORECASE)
        features['id_names'] = id_names[:20]
        
        return features
    
    def compute_similarity(self, content1, content2):
        if not content1 or not content2:
            return 0.0
        
        if isinstance(content1, bytes):
            content1 = content1.decode('utf-8', errors='ignore')
        if isinstance(content2, bytes):
            content2 = content2.decode('utf-8', errors='ignore')
        
        matcher = SequenceMatcher(None, content1, content2)
        return matcher.ratio()
    
    def compare_features(self, features1, features2):
        if not features1 or not features2:
            return 0.0
        
        score = 0.0
        weights = {
            'title': 0.2,
            'form_count': 0.15,
            'link_count': 0.1,
            'script_count': 0.1,
            'meta_tags': 0.15,
            'class_names': 0.15,
            'id_names': 0.15
        }
        
        if features1.get('title') and features2.get('title'):
            title_sim = SequenceMatcher(None, features1['title'], features2['title']).ratio()
            score += title_sim * weights['title']
        
        count_keys = ['form_count', 'link_count', 'script_count']
        for key in count_keys:
            if features1.get(key) is not None and features2.get(key) is not None:
                max_count = max(features1[key], features2[key])
                if max_count > 0:
                    similarity = 1 - abs(features1[key] - features2[key]) / max_count
                    score += similarity * weights[key]
                else:
                    score += weights[key]
        
        list_keys = ['meta_tags', 'class_names', 'id_names']
        for key in list_keys:
            list1 = set(features1.get(key, []))
            list2 = set(features2.get(key, []))
            
            if list1 or list2:
                intersection = len(list1 & list2)
                union = len(list1 | list2)
                jaccard = intersection / union if union > 0 else 0
                score += jaccard * weights[key]
        
        return score
    
    def add_known_site(self, name, host, port=80):
        content = self.fetch_page_content(host, port)
        
        if content:
            self.known_sites[name] = {
                'host': host,
                'port': port,
                'body_hash': self.compute_body_hash(content),
                'content': content,
                'features': self.extract_structural_features(content)
            }
            return True
        return False
    
    def detect_clone(self, target_host, target_port=80):
        target_content = self.fetch_page_content(target_host, target_port)
        
        if not target_content:
            return None
        
        target_hash = self.compute_body_hash(target_content)
        target_features = self.extract_structural_features(target_content)
        
        results = []
        
        for name, known_site in self.known_sites.items():
            if target_hash == known_site['body_hash']:
                results.append({
                    'name': name,
                    'match_type': 'exact',
                    'similarity': 100.0,
                    'warning': f'EXACT MATCH with {name}'
                })
                continue
            
            body_similarity = self.compute_similarity(target_content, known_site['content'])
            feature_similarity = self.compare_features(target_features, known_site['features'])
            
            overall_similarity = (body_similarity * 0.6 + feature_similarity * 0.4) * 100
            
            if overall_similarity >= 70:
                warning_level = 'CRITICAL' if overall_similarity >= 90 else 'HIGH' if overall_similarity >= 80 else 'MEDIUM'
                
                results.append({
                    'name': name,
                    'match_type': 'similar',
                    'similarity': round(overall_similarity, 1),
                    'body_similarity': round(body_similarity * 100, 1),
                    'feature_similarity': round(feature_similarity * 100, 1),
                    'warning': f'{warning_level}: This site matches {overall_similarity:.0f}% with {name}'
                })
        
        results.sort(key=lambda x: x['similarity'], reverse=True)
        
        return {
            'target': target_host,
            'matches': results,
            'is_likely_clone': len(results) > 0 and results[0]['similarity'] >= 75
        }
    
    def load_known_marketplaces(self):
        sample_sites = {
            'Sample Market A': ('marketa.onion', 80),
            'Sample Forum B': ('forumb.onion', 80),
        }
        
        for name, (host, port) in sample_sites.items():
            if self.logger:
                self.logger.debug(f"Loading known site: {name}")
