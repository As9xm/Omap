import re

HTTP_SIGNATURES = [
    (r'Apache/([\d.]+)', 'Apache'),
    (r'nginx/([\d.]+)', 'Nginx'),
    (r'Microsoft-IIS/([\d.]+)', 'IIS'),
    (r'lighttpd/([\d.]+)', 'Lighttpd'),
    (r'Caddy', 'Caddy'),
    (r'LiteSpeed', 'LiteSpeed'),
    (r'Cloudflare', 'Cloudflare'),
]

SSH_SIGNATURES = [
    (r'SSH-([\d.]+)-OpenSSH_([\d.]+)', 'OpenSSH'),
    (r'SSH-([\d.]+)-libssh_([\d.]+)', 'libssh'),
    (r'SSH-.*Dropbear', 'Dropbear'),
]

FTP_SIGNATURES = [
    (r'220.*ProFTPD ([\d.]+)', 'ProFTPD'),
    (r'220.*vsftpd ([\d.]+)', 'vsftpd'),
    (r'220.*FileZilla', 'FileZilla'),
    (r'220.*Pure-FTPd', 'Pure-FTPd'),
]

SMTP_SIGNATURES = [
    (r'220.*Postfix', 'Postfix'),
    (r'220.*Exim ([\d.]+)', 'Exim'),
    (r'220.*Sendmail', 'Sendmail'),
    (r'220.*Microsoft ESMTP', 'Exchange'),
]

BITCOIN_SIGNATURES = [
    (r'/Satoshi:([\d.]+)/', 'Bitcoin Core'),
    (r'bitcoind', 'Bitcoin Daemon'),
]

def identify_service(banner, port):
    if not banner:
        return None, None
    
    banner_str = banner.decode('utf-8', errors='ignore') if isinstance(banner, bytes) else banner
    
    if port in [80, 443, 8000, 8080, 8443, 8888]:
        for pattern, name in HTTP_SIGNATURES:
            match = re.search(pattern, banner_str, re.IGNORECASE)
            if match:
                version = match.group(1) if match.groups() else 'unknown'
                return name, version
        if 'HTTP' in banner_str.upper():
            return 'HTTP', 'unknown'
    
    if port in [22, 2222]:
        for pattern, name in SSH_SIGNATURES:
            match = re.search(pattern, banner_str)
            if match:
                version = match.group(2) if len(match.groups()) >= 2 else match.group(1) if match.groups() else 'unknown'
                return name, version
        if 'SSH' in banner_str.upper():
            return 'SSH', 'unknown'
    
    if port == 21:
        for pattern, name in FTP_SIGNATURES:
            match = re.search(pattern, banner_str)
            if match:
                version = match.group(1) if match.groups() else 'unknown'
                return name, version
        if 'FTP' in banner_str.upper():
            return 'FTP', 'unknown'
    
    if port in [25, 587, 465]:
        for pattern, name in SMTP_SIGNATURES:
            match = re.search(pattern, banner_str)
            if match:
                version = match.group(1) if match.groups() else 'unknown'
                return name, version
        if 'SMTP' in banner_str.upper() or 'ESMTP' in banner_str.upper():
            return 'SMTP', 'unknown'
    
    if port in [8333, 8332]:
        for pattern, name in BITCOIN_SIGNATURES:
            match = re.search(pattern, banner_str)
            if match:
                version = match.group(1) if match.groups() else 'unknown'
                return name, version
    
    return None, None
