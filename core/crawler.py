import re
from urllib.parse import urljoin, urlparse
from html.parser import HTMLParser

class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.meta_redirects = []
        self.js_redirects = []
    
    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        
        if tag == 'a' and 'href' in attrs_dict:
            self.links.append(attrs_dict['href'])
        
        elif tag == 'link' and 'href' in attrs_dict:
            self.links.append(attrs_dict['href'])
        
        elif tag == 'meta' and attrs_dict.get('http-equiv', '').lower() == 'refresh':
            content = attrs_dict.get('content', '')
            match = re.search(r'url=(.+)', content, re.IGNORECASE)
            if match:
                self.meta_redirects.append(match.group(1).strip())
        
        elif tag == 'script' and 'src' in attrs_dict:
            self.links.append(attrs_dict['src'])
        
        elif tag == 'img' and 'src' in attrs_dict:
            self.links.append(attrs_dict['src'])
        
        elif tag == 'iframe' and 'src' in attrs_dict:
            self.links.append(attrs_dict['src'])
    
    def handle_data(self, data):
        js_redirect_patterns = [
            r'window\.location\s*=\s*[\'"]([^\'"]+)[\'"]',
            r'location\.href\s*=\s*[\'"]([^\'"]+)[\'"]',
            r'document\.location\s*=\s*[\'"]([^\'"]+)[\'"]'
        ]
        
        for pattern in js_redirect_patterns:
            matches = re.findall(pattern, data)
            self.js_redirects.extend(matches)

class DarkWebCrawler:
    def __init__(self, connector, logger=None, max_depth=2, max_pages=50):
        self.connector = connector
        self.logger = logger
        self.max_depth = max_depth
        self.max_pages = max_pages
        
        self.visited = set()
        self.discovered = {}
        self.dead_links = []
        self.soft_404s = []
    
    def fetch_page(self, host, port, path, method='GET', timeout=15):
        try:
            sock = self.connector.create_connection(host, port, timeout=timeout)
            sock.settimeout(timeout)
            
            request = f"{method} {path} HTTP/1.1\r\n"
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
            return response
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Error fetching {path}: {e}")
            return None
    
    def parse_status_code(self, response):
        if not response:
            return None
        
        try:
            status_line = response.split(b'\r\n')[0].decode('utf-8', errors='ignore')
            match = re.search(r'HTTP/[\d.]+ (\d+)', status_line)
            if match:
                return int(match.group(1))
        except Exception:
            pass
        return None
    
    def extract_body(self, response):
        if not response:
            return ''
        
        try:
            body_start = response.find(b'\r\n\r\n')
            if body_start != -1:
                body = response[body_start + 4:].decode('utf-8', errors='ignore')
                return body
        except Exception:
            pass
        return ''
    
    def is_soft_404(self, response, path):
        body = self.extract_body(response)
        
        soft_404_indicators = [
            'page not found',
            'error 404',
            'not exist',
            'no such page',
            'file not found',
            'cannot find'
        ]
        
        body_lower = body.lower()
        for indicator in soft_404_indicators:
            if indicator in body_lower:
                return True
        
        if len(body) < 500 and ('404' in body or 'not found' in body_lower):
            return True
        
        return False
    
    def extract_links(self, html_content, base_url):
        parser = LinkExtractor()
        try:
            parser.feed(html_content)
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Error parsing HTML: {e}")
        
        all_links = parser.links + parser.meta_redirects + parser.js_redirects
        
        normalized_links = []
        for link in all_links:
            if not link:
                continue
            
            if link.startswith('#') or link.startswith('javascript:') or link.startswith('mailto:'):
                continue
            
            absolute_url = urljoin(base_url, link)
            
            parsed = urlparse(absolute_url)
            if parsed.netloc and not parsed.netloc.endswith('.onion'):
                continue
            
            normalized_links.append(absolute_url)
        
        return list(set(normalized_links))
    
    def crawl_internal(self, target, port=80, start_path='/', passive=False):
        self.visited.clear()
        self.discovered.clear()
        self.dead_links.clear()
        self.soft_404s.clear()

        base_url = f"http://{target}:{port}"
        queue = [(start_path, 0)]
        
        while queue and len(self.visited) < self.max_pages:
            path, depth = queue.pop(0)
            
            if path in self.visited or depth > self.max_depth:
                continue
            
            full_url = urljoin(base_url, path)
            
            if self.logger:
                self.logger.debug(f"Crawling: {path} (depth {depth})")
            
            if passive:
                response = self.fetch_page(target, port, path, method='HEAD', timeout=10)
                method = 'HEAD'
            else:
                response = self.fetch_page(target, port, path, method='GET', timeout=15)
                method = 'GET'
            
            self.visited.add(path)
            
            if not response:
                self.dead_links.append(path)
                continue
            
            status_code = self.parse_status_code(response)
            
            if status_code == 404:
                self.dead_links.append(path)
                continue
            
            if status_code and 200 <= status_code < 300:
                if self.is_soft_404(response, path):
                    self.soft_404s.append(path)
                    continue
                
                self.discovered[path] = {
                    'status': status_code,
                    'depth': depth,
                    'method': method
                }
                
                if not passive and depth < self.max_depth:
                    body = self.extract_body(response)
                    links = self.extract_links(body, base_url)
                    
                    internal_links = []
                    for link in links:
                        parsed = urlparse(link)
                        if parsed.netloc == target or not parsed.netloc:
                            link_path = parsed.path or '/'
                            if parsed.query:
                                link_path = f"{link_path}?{parsed.query}"
                            if link_path not in self.visited:
                                internal_links.append(link_path)
                                queue.append((link_path, depth + 1))
                    
                    self.discovered[path]['internal_links'] = internal_links
            
            elif status_code and status_code >= 400:
                self.dead_links.append(path)
        
        return {
            'discovered': self.discovered,
            'dead_links': self.dead_links,
            'soft_404s': self.soft_404s,
            'total_pages': len(self.visited)
        }
    
    def extract_directories(self):
        directories = set()
        
        for path in self.discovered.keys():
            parts = path.split('/')
            for i in range(1, len(parts)):
                directory = '/'.join(parts[:i+1])
                if not directory.endswith('/'):
                    directory += '/'
                directories.add(directory)
        
        return sorted(list(directories))
