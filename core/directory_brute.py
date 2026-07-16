import re
import time

class DirectoryBruteforcer:
    def __init__(self, connector, logger=None):
        self.connector = connector
        self.logger = logger
        
        self.default_wordlist = [
            'admin', 'administrator', 'login', 'panel', 'dashboard',
            'api', 'v1', 'v2', 'test', 'dev', 'staging',
            'backup', 'backups', 'old', 'new', 'tmp', 'temp',
            'config', 'conf', 'settings', 'setup', 'install',
            'uploads', 'files', 'images', 'assets', 'static',
            'js', 'css', 'fonts', 'media', 'docs', 'documentation',
            'user', 'users', 'account', 'accounts', 'profile',
            'search', 'results', 'api/v1', 'api/v2', 'graphql',
            'logs', 'log', 'debug', 'error', 'errors',
            'private', 'secret', 'hidden', 'internal', 'restricted',
            'wp-admin', 'wp-content', 'wp-includes', 'wordpress',
            'phpmyadmin', 'pma', 'mysql', 'database', 'db',
            '.git', '.svn', '.env', '.config', '.htaccess',
            'robots.txt', 'sitemap.xml', 'crossdomain.xml',
            'favicon.ico', 'humans.txt', 'security.txt',
            'download', 'downloads', 'archive', 'archives',
            'shop', 'store', 'cart', 'checkout', 'payment',
            'forum', 'forums', 'board', 'community', 'blog'
        ]
    
    def test_path(self, host, port, path, method='GET', timeout=5):
        try:
            sock = self.connector.create_connection(host, port, timeout=timeout)
            sock.settimeout(timeout)
            
            request = f"{method} {path} HTTP/1.1\r\n"
            request += f"Host: {host}\r\n"
            request += "User-Agent: Mozilla/5.0\r\n"
            request += "Connection: close\r\n\r\n"
            
            sock.sendall(request.encode())
            
            response = b''
            timeout_start = time.time()

            while True:
                if time.time() - timeout_start > timeout:
                    break
                chunk = sock.recv(1024)
                if not chunk:
                    break
                response += chunk
                if len(response) > 5000:
                    break

            sock.close()

            status_line = response.split(b'\r\n')[0].decode('utf-8', errors='ignore')
            status_code = None

            match = re.search(r'HTTP/[\d.]+ (\d+)', status_line)
            if match:
                status_code = int(match.group(1))
            
            return {
                'path': path,
                'status': status_code,
                'exists': status_code not in [None, 404],
                'accessible': status_code in [200, 201, 301, 302, 401, 403]
            }
        
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Path test error for {path}: {e}")
            return {'path': path, 'status': None, 'exists': False, 'accessible': False}
    
    def bruteforce(self, host, port=80, wordlist=None, extensions=None, base_path='/', threads=5):
        if wordlist is None:
            wordlist = self.default_wordlist
        
        if extensions is None:
            extensions = ['', '.php', '.html', '.txt', '.json', '.xml']
        
        results = {
            'found': [],
            'accessible': [],
            'forbidden': [],
            'redirects': [],
            'total_tested': 0
        }
        
        paths_to_test = []
        for word in wordlist:
            for ext in extensions:
                path = f"{base_path}{word}{ext}"
                paths_to_test.append(path)
        
        if self.logger:
            self.logger.info(f"Testing {len(paths_to_test)} paths...")
        
        from concurrent.futures import ThreadPoolExecutor, as_completed
        
        with ThreadPoolExecutor(max_workers=threads) as executor:
            future_to_path = {executor.submit(self.test_path, host, port, path): path for path in paths_to_test}
            
            for future in as_completed(future_to_path):
                result = future.result()
                results['total_tested'] += 1
                
                if result['exists']:
                    results['found'].append(result)
                    
                    if result['status'] in [200, 201]:
                        results['accessible'].append(result)
                    elif result['status'] in [401, 403]:
                        results['forbidden'].append(result)
                    elif result['status'] in [301, 302, 307, 308]:
                        results['redirects'].append(result)
        
        return results
