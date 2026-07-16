import re
from urllib.parse import urlparse

def validate_onion_address(address):
    address = address.strip()
    if not address:
        return None

    parsed = urlparse(address if '://' in address else f'http://{address}')
    host = (parsed.hostname or '').lower().strip('.')
    if not host.endswith('.onion'):
        return None

    onion_pattern = r'^[a-z2-7]{16}\.onion$|^[a-z2-7]{56}\.onion$'

    if re.match(onion_pattern, host):
        return host
    return None

def validate_port(port):
    try:
        port = int(port)
        if 1 <= port <= 65535:
            return port
    except (ValueError, TypeError):
        pass
    return None

def parse_port_spec(port_spec):
    ports = []
    
    if port_spec == '-':
        return list(range(1, 65536))
    
    parts = port_spec.split(',')
    for part in parts:
        part = part.strip()
        if '-' in part:
            try:
                start, end = part.split('-')
                start = int(start.strip())
                end = int(end.strip())
                if 1 <= start <= end <= 65535:
                    ports.extend(range(start, end + 1))
            except ValueError:
                continue
        else:
            port = validate_port(part)
            if port:
                ports.append(port)
    
    return sorted(list(set(ports)))

def validate_socks_proxy(proxy_str):
    try:
        if ':' in proxy_str:
            host, port = proxy_str.split(':')
            port = int(port)
            if 1 <= port <= 65535:
                return host, port
    except (ValueError, TypeError):
        pass
    return None
