DEFAULT_SOCKS_HOST = '127.0.0.1'
DEFAULT_SOCKS_PORT = 9050
DEFAULT_TIMEOUT = 10
DEFAULT_THREADS = 10

TIMING_PROFILES = {
    'stealth': {
        'connection_delay': (0.5, 2.0),
        'max_threads': 3,
        'timeout': 15,
        'randomize_ports': True
    },
    'normal': {
        'connection_delay': (0.1, 0.5),
        'max_threads': 10,
        'timeout': 10,
        'randomize_ports': False
    },
    'aggressive': {
        'connection_delay': (0, 0.1),
        'max_threads': 50,
        'timeout': 5,
        'randomize_ports': False
    }
}

BANNER = '''
Tor Network Scanner
Onion Service Port Scanner
'''
