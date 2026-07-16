#!/usr/bin/env python3

import sys
import json
import argparse
import time
from colorama import Fore, Style

from config.settings import BANNER, DEFAULT_SOCKS_HOST, DEFAULT_SOCKS_PORT
from core.tor_connector import TorConnector
from core.port_scanner import PortScanner
from core.service_detector import ServiceDetector
from core.os_fingerprint import OSFingerprinter
from core.adaptive_timing import AdaptiveTiming
from core.metadata_detector import MetadataDetector
from core.http_fingerprint import HTTPFingerprinter
from core.circuit_rotation import CircuitRotator
from core.crawler import DarkWebCrawler
from core.tls_fingerprint import TLSFingerprinter
from core.clone_detector import CloneDetector
from core.deanon_detector import DeanonDetector
from core.vuln_scanner import VulnerabilityScanner
from core.intelligence import IntelligenceGatherer
from core.directory_brute import DirectoryBruteforcer
from data.common_ports import TOP_100_PORTS, COMMON_ONION_PORTS, WEB_PORTS, PORT_SERVICE_MAP
from output.formatter import Formatter
from output.reporter import Reporter
from output.html_reporter import HTMLReporter
from output.store import ScanStore
from utils.validators import validate_onion_address, parse_port_spec, validate_socks_proxy
from utils.logger import Logger
from utils.multi_target import MultiTargetScanner, ScanProfile

def parse_arguments():
    parser = argparse.ArgumentParser(
        description='Tor network scanner for onion services',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  omap.py example.onion                           Scan top 100 ports
  omap.py -p 80,443 example.onion                 Scan specific ports
  omap.py -sV -O example.onion                    Service + OS detection
  omap.py --http-fingerprint example.onion        Deep HTTP analysis
  omap.py --metadata example.onion                Hidden service metadata
  omap.py --adaptive --rotate-circuit 50 ex.onion Adaptive + circuit rotation
  omap.py --crawl --max-depth 3 example.onion     Internal crawling
  omap.py --tls-fingerprint example.onion         TLS analysis
  omap.py --detect-clone example.onion            Clone detection
  omap.py --check-deanon example.onion            Deanonymization check
  omap.py --vuln-scan example.onion                Vulnerability scanning
  omap.py --intelligence example.onion             Extract PGP/crypto/secrets
  omap.py --dir-brute example.onion                Directory bruteforce
  omap.py --profile deep example.onion             Use the deep profile
  omap.py --targets targets.txt                    Scan targets listed in a file
  omap.py --diff a.json b.json                     Compare two scan results
  omap.py -oJ out.json -oC out.csv target.onion    Save JSON + CSV reports
        '''
    )
    
    parser.add_argument('target', nargs='?', help='.onion address or URL to scan')
    parser.add_argument('--diff', nargs='+', metavar='SPEC', help='Compare two scans: --diff a.json b.json, or --diff target (two latest SQLite runs)')
    parser.add_argument('-p', '--ports', help='Port specification (e.g., 22,80,443 or 1-1000 or - for all)', default=None)
    parser.add_argument('--top-ports', type=int, help='Scan top N ports', metavar='N')
    parser.add_argument('-sS', '--stealth', action='store_true', help='Stealth scan mode (slower, randomized)')
    parser.add_argument('-sA', '--aggressive', action='store_true', help='Aggressive scan mode (fast, parallel)')
    parser.add_argument('-sV', '--service-detect', action='store_true', help='Detect service versions and grab banners')
    parser.add_argument('-O', '--os-detect', action='store_true', help='Enable OS fingerprinting (banner/timing analysis)')
    parser.add_argument('--http-fingerprint', action='store_true', help='Deep HTTP fingerprinting (headers, endpoints, tech stack)')
    parser.add_argument('--metadata', action='store_true', help='Detect hidden service metadata (favicon, tech, classification)')
    parser.add_argument('--adaptive', action='store_true', help='Enable adaptive timing (auto-adjust speed based on network)')
    parser.add_argument('--rotate-circuit', type=int, metavar='N', help='Rotate Tor circuit every N ports (requires ControlPort 9051)')
    parser.add_argument('--tor-password', help='Tor control port password (if required)', default=None)
    parser.add_argument('--crawl', action='store_true', help='Crawler mode (extract links and follow internal pages)')
    parser.add_argument('--max-depth', type=int, default=2, help='Maximum crawl depth (default: 2)')
    parser.add_argument('--max-pages', type=int, default=50, help='Maximum pages to crawl (default: 50)')
    parser.add_argument('--passive-crawl', action='store_true', help='Use HEAD requests only (stealth crawling)')
    parser.add_argument('--tls-fingerprint', action='store_true', help='TLS fingerprinting (ciphers, versions, certificates)')
    parser.add_argument('--detect-clone', action='store_true', help='Detect clones/mirrors (body fingerprinting, similarity)')
    parser.add_argument('--check-deanon', action='store_true', help='Check for deanonymization indicators (leaks, external resources)')
    parser.add_argument('--vuln-scan', action='store_true', help='Vulnerability scanning (SQLi, XSS, Path Traversal, Command Injection)')
    parser.add_argument('--intelligence', action='store_true', help='Intelligence gathering (PGP keys, crypto addresses, hidden data)')
    parser.add_argument('--wordlist', help='Custom wordlist file for directory bruteforce')
    parser.add_argument('--dir-brute', action='store_true', help='Directory/file bruteforce mode (built-in or --wordlist)')
    parser.add_argument('--profile', help='Use scan profile (quick/standard/full/stealth/deep)')
    parser.add_argument('--targets', help='File with multiple targets (one per line)')
    parser.add_argument('--output-html', help='Save HTML report', metavar='FILE')
    parser.add_argument('-oC', '--output-csv', help='Output results to CSV file', metavar='FILE')
    parser.add_argument('--no-history', action='store_true', help='Do not record this scan into the local SQLite history (omap.db)')
    parser.add_argument('--proxy', help='SOCKS5 proxy address (default: 127.0.0.1:9050; Tor Browser often uses 127.0.0.1:9150)', default=f'{DEFAULT_SOCKS_HOST}:{DEFAULT_SOCKS_PORT}')
    parser.add_argument('-v', '--verbose', action='count', default=0, help='Increase verbosity level (use -vv for more)')
    parser.add_argument('-oJ', '--output-json', help='Output results to JSON file', metavar='FILE')
    parser.add_argument('-oX', '--output-xml', help='Output results to XML file', metavar='FILE')
    parser.add_argument('-oN', '--output-normal', help='Output results to text file', metavar='FILE')
    parser.add_argument('--timeout', type=int, help='Connection timeout in seconds', default=None)
    parser.add_argument('--threads', type=int, help='Maximum number of threads', default=None)
    parser.add_argument('--version', action='version', version='Tor Network Scanner')
    
    return parser.parse_args()


def apply_scan_profile(args):
    if not args.profile:
        return

    profile_manager = ScanProfile()
    profile = profile_manager.get_profile(args.profile)
    if not profile:
        available = ', '.join(profile_manager.list_profiles())
        raise ValueError(f"Unknown profile '{args.profile}'. Available profiles: {available}")

    if profile.get('mode') == 'stealth' and not args.aggressive:
        args.stealth = True

    profile_ports = profile.get('ports')
    if profile_ports and not args.ports and args.top_ports is None:
        if profile_ports.startswith('top-'):
            args.top_ports = int(profile_ports.split('-', 1)[1])
        else:
            args.ports = profile_ports

    for option, value in profile.items():
        if option in {'mode', 'ports'}:
            continue

        current_value = getattr(args, option, None)
        if isinstance(value, bool):
            if not current_value:
                setattr(args, option, value)
        elif current_value is None:
            setattr(args, option, value)


def load_targets(args):
    if args.target and args.targets:
        raise ValueError("Use either a single target or --targets, not both")

    raw_targets = []
    if args.targets:
        try:
            with open(args.targets, 'r', encoding='utf-8') as handle:
                raw_targets = [
                    line.strip() for line in handle
                    if line.strip() and not line.lstrip().startswith('#')
                ]
        except OSError as exc:
            raise ValueError(f"Unable to read targets file: {exc}") from exc
    elif args.target:
        raw_targets = [args.target]
    else:
        raise ValueError("Provide a target or use --targets FILE")

    valid_targets = []
    invalid_targets = []
    for raw_target in raw_targets:
        target = validate_onion_address(raw_target)
        if target:
            valid_targets.append(target)
        else:
            invalid_targets.append(raw_target)

    if invalid_targets:
        invalid_preview = ', '.join(invalid_targets[:5])
        raise ValueError(f"Invalid .onion address(es): {invalid_preview}")

    deduped_targets = list(dict.fromkeys(valid_targets))
    if not deduped_targets:
        raise ValueError("No valid targets were found")

    return deduped_targets


def resolve_ports(args, logger):
    if args.ports:
        if args.ports == '-':
            logger.info("Scanning all 65535 ports (this may take a while)")
            return list(range(1, 65536))

        ports = parse_port_spec(args.ports)
        if not ports:
            raise ValueError(f"Invalid port specification: {args.ports}")
        return ports

    if args.top_ports:
        if args.top_ports <= 100:
            return TOP_100_PORTS[:args.top_ports]
        return COMMON_ONION_PORTS[:args.top_ports]

    return TOP_100_PORTS


def save_outputs(args, logger, reporter, formatter, target):
    if args.output_json:
        logger.info(f"Saving JSON output to {args.output_json}...")
        if reporter.save_to_file(args.output_json, reporter.export_json()):
            logger.success(f"JSON output saved to {args.output_json}")
        else:
            logger.error("Failed to save JSON output")

    if args.output_xml:
        logger.info(f"Saving XML output to {args.output_xml}...")
        xml_output = formatter.format_xml(target, reporter.scan_data['results'], reporter.scan_data)
        if reporter.save_to_file(args.output_xml, xml_output):
            logger.success(f"XML output saved to {args.output_xml}")
        else:
            logger.error("Failed to save XML output")

    if args.output_normal:
        logger.info(f"Saving text output to {args.output_normal}...")
        text_output = formatter.format_text(target, reporter.scan_data['results'])
        if reporter.save_to_file(args.output_normal, text_output):
            logger.success(f"Text output saved to {args.output_normal}")
        else:
            logger.error("Failed to save text output")

    if args.output_html:
        logger.info(f"Saving HTML output to {args.output_html}...")
        html_output = HTMLReporter().generate(reporter.scan_data, target)
        if reporter.save_to_file(args.output_html, html_output):
            logger.success(f"HTML output saved to {args.output_html}")
        else:
            logger.error("Failed to save HTML output")

    if args.output_csv:
        logger.info(f"Saving CSV output to {args.output_csv}...")
        csv_output = formatter.format_csv(target, reporter.scan_data)
        if reporter.save_to_file(args.output_csv, csv_output):
            logger.success(f"CSV output saved to {args.output_csv}")
        else:
            logger.error("Failed to save CSV output")


def _load_scan_file(path):
    import json
    with open(path, 'r', encoding='utf-8') as handle:
        return json.load(handle)


def _open_ports(scan_data):
    return set(scan_data.get('open_ports', []))


def _deanon_issues(scan_data):
    issues = []
    deanon = scan_data.get('deanon')
    if isinstance(deanon, dict):
        for port_result in deanon.values():
            if isinstance(port_result, dict):
                issues.extend(port_result.get('issues', []))
    return issues


def _vuln_types(scan_data):
    vulns = scan_data.get('vulnerabilities')
    if isinstance(vulns, dict):
        return {v.get('type') for v in vulns.get('vulnerabilities', [])}
    return set()


def _tls_certs(scan_data):
    certs = {}
    tls = scan_data.get('tls_fingerprint')
    if isinstance(tls, dict):
        for port, result in tls.items():
            cert = result.get('cert') if isinstance(result, dict) else None
            if cert:
                certs[port] = (cert.get('notAfter'), scan_data.get('tls_fingerprint', {}).get(port, {}).get('cert_fingerprint'))
    return certs


def run_diff(specs, logger):
    import json

    scans = []
    if len(specs) == 1:
        store = ScanStore()
        target = specs[0]
        stored = store.latest(target, limit=2)
        if len(stored) < 2:
            logger.error(f"Not enough stored scans for {target} to diff (need 2)")
            return 1
        scans = stored
        older, newer = scans[1], scans[0]
        logger.info(f"Comparing two latest stored scans for {target}")
    elif len(specs) == 2:
        try:
            older = _load_scan_file(specs[0])
            newer = _load_scan_file(specs[1])
        except OSError as exc:
            logger.error(f"Could not read scan file: {exc}")
            return 1
    else:
        logger.error("--diff expects either one target name or two JSON files")
        return 1

    print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}Scan Diff{Style.RESET_ALL}")
    print(f"  Older: {older.get('start_time', 'unknown')}")
    print(f"  Newer: {newer.get('start_time', 'unknown')}")

    old_ports = _open_ports(older)
    new_ports = _open_ports(newer)
    added = sorted(new_ports - old_ports)
    removed = sorted(old_ports - new_ports)
    print(f"\n  {Fore.CYAN}Ports{Style.RESET_ALL}")
    print(f"    Added:   {Fore.GREEN}{', '.join(str(p) for p in added) or 'none'}{Style.RESET_ALL}")
    print(f"    Removed: {Fore.RED}{', '.join(str(p) for p in removed) or 'none'}{Style.RESET_ALL}")

    old_deanon = {i.get('description') for i in _deanon_issues(older)}
    new_deanon = {i.get('description') for i in _deanon_issues(newer)}
    new_issues = sorted(new_deanon - old_deanon)
    print(f"\n  {Fore.CYAN}Deanon Issues (new){Style.RESET_ALL}")
    if new_issues:
        for issue in new_issues[:20]:
            print(f"    {Fore.RED}+ {issue}{Style.RESET_ALL}")
    else:
        print(f"    {Fore.GREEN}none{Style.RESET_ALL}")

    old_vulns = _vuln_types(older)
    new_vulns = _vuln_types(newer)
    new_vuln_types = sorted(new_vulns - old_vulns)
    print(f"\n  {Fore.CYAN}Vulnerabilities (new types){Style.RESET_ALL}")
    if new_vuln_types:
        for v in new_vuln_types:
            print(f"    {Fore.RED}+ {v}{Style.RESET_ALL}")
    else:
        print(f"    {Fore.GREEN}none{Style.RESET_ALL}")

    old_certs = _tls_certs(older)
    new_certs = _tls_certs(newer)
    cert_changes = [p for p in new_certs if old_certs.get(p) != new_certs.get(p)]
    print(f"\n  {Fore.CYAN}TLS Certificates{Style.RESET_ALL}")
    if cert_changes:
        for p in cert_changes:
            print(f"    {Fore.YELLOW}~ port {p} cert changed{Style.RESET_ALL}")
    else:
        print(f"    {Fore.GREEN}no changes{Style.RESET_ALL}")

    print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
    return 0



def scan_target(target, args, logger, socks_host, socks_port):
    if args.stealth and args.aggressive:
        raise ValueError("Cannot use both stealth and aggressive modes simultaneously")

    scan_mode = 'stealth' if args.stealth else 'aggressive' if args.aggressive else 'normal'
    ports = resolve_ports(args, logger)
    default_proxy = f"{DEFAULT_SOCKS_HOST}:{DEFAULT_SOCKS_PORT}"
    using_default_proxy = args.proxy == default_proxy

    logger.info(f"Initializing Tor connection via {socks_host}:{socks_port}...")
    connector = TorConnector(socks_host, socks_port, timeout=args.timeout if args.timeout else 10)

    logger.info("Testing Tor connectivity...")
    if not connector.test_connection():
        fallback_port = 9150
        if using_default_proxy and socks_host == DEFAULT_SOCKS_HOST and socks_port != fallback_port:
            logger.warning("Could not verify Tor connection on 127.0.0.1:9050")
            logger.info("Trying Tor Browser SOCKS proxy on 127.0.0.1:9150...")
            fallback_connector = TorConnector(socks_host, fallback_port, timeout=args.timeout if args.timeout else 10)
            if fallback_connector.test_connection():
                connector = fallback_connector
                socks_port = fallback_port
                logger.success("Tor Browser proxy detected on 127.0.0.1:9150")
            else:
                logger.warning("Could not verify Tor connection")
                logger.warning("Make sure Tor or Tor Browser is running and the SOCKS5 proxy is available")
                logger.info("Proceeding anyway...")
        else:
            logger.warning("Could not verify Tor connection")
            logger.warning("Make sure Tor or Tor Browser is running and the SOCKS5 proxy is available")
            logger.info("Proceeding anyway...")
    else:
        logger.success("Tor connection verified")

    adaptive = AdaptiveTiming() if args.adaptive else None
    if adaptive:
        logger.info("Adaptive timing enabled")

    rotator = None
    if args.rotate_circuit:
        rotator = CircuitRotator(logger=logger)
        logger.info(f"Circuit rotation enabled - rotating every {args.rotate_circuit} ports")

    formatter = Formatter(output_format='console', verbosity=args.verbose)
    reporter = Reporter()

    print(formatter.format_scan_header(target, len(ports), scan_mode.upper()))
    logger.info(f"Starting {scan_mode} scan on {target}...")
    logger.info(f"Scanning {len(ports)} ports...")

    reporter.start_scan(target, len(ports))

    scanner = PortScanner(
        connector,
        logger=logger,
        mode=scan_mode,
        max_threads=args.threads if args.threads else None,
        adaptive=adaptive
    )

    banners_collected = {}
    timing_data = []
    ports_scanned = 0

    def progress_callback(current, total, port, is_open):
        nonlocal ports_scanned
        ports_scanned += 1

        if args.verbose >= 1:
            progress = formatter.format_progress(current, total, port, is_open)
            if progress:
                print(progress, end='', flush=True)

        if rotator and args.rotate_circuit:
            rotator.rotate_if_needed(ports_scanned, args.rotate_circuit, password=args.tor_password)

    start_time = time.time()
    open_ports = scanner.scan_ports(target, ports, progress_callback=progress_callback)

    if args.verbose >= 1:
        print()

    if not open_ports:
        logger.warning("No open ports found")
        reporter.end_scan()
        print(formatter.format_results_summary([], len(ports), time.time() - start_time))
        return reporter, formatter

    logger.success(f"Found {len(open_ports)} open port(s)")
    print(f"\n{Fore.CYAN}PORT      STATE  SERVICE{Style.RESET_ALL}")

    if args.service_detect:
        logger.info("Performing service detection...")
        detector = ServiceDetector(connector, logger=logger)

        def service_progress(current, total, port):
            if args.verbose >= 1:
                print(f"\r[{current}/{total}] Detecting service on port {port}...", end='', flush=True)

        service_results = detector.detect_services(target, open_ports, progress_callback=service_progress)
        if args.verbose >= 1:
            print()

        for result in service_results:
            reporter.add_result(result)
            print(formatter.format_open_port(result['port'], service_info=result), end='')
            if result.get('banner'):
                banners_collected[result['port']] = result['banner']
    else:
        for port in open_ports:
            result = {
                'port': port,
                'state': 'open',
                'service': PORT_SERVICE_MAP.get(port, 'unknown'),
                'version': None,
                'banner': None
            }
            reporter.add_result(result)
            print(formatter.format_open_port(port), end='')

    if args.os_detect:
        print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
        logger.info("Performing OS fingerprinting...")
        fingerprinter = OSFingerprinter(logger=logger)
        os_result = fingerprinter.fingerprint(open_ports, banners_collected, timing_data)
        print(f"{Fore.GREEN}OS Detection:{Style.RESET_ALL}")
        print(f"  OS: {Fore.YELLOW}{os_result['os']}{Style.RESET_ALL}")
        print(f"  Confidence: {Fore.YELLOW}{os_result['confidence'] * 100:.0f}%{Style.RESET_ALL}")
        print(f"  Details: {os_result['details']}")
        reporter.scan_data['os_fingerprint'] = os_result

    http_ports = [port for port in open_ports if port in WEB_PORTS]

    if args.http_fingerprint:
        if not http_ports:
            logger.warning("HTTP fingerprinting requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Performing HTTP fingerprinting...")
            http_fp = HTTPFingerprinter(connector, logger=logger)
            http_results = {}

            for port in http_ports:
                logger.info(f"Analyzing HTTP on port {port}...")
                fp_result = http_fp.fingerprint(target, port)
                http_results[port] = fp_result

                print(f"\n{Fore.GREEN}HTTP Fingerprint for port {port}:{Style.RESET_ALL}")
                if fp_result['security_headers']:
                    print(f"  Security Headers ({fp_result['security_headers']['total_found']}/{len(http_fp.security_headers)}):")
                    print(f"    Security Score: {Fore.YELLOW}{fp_result['security_headers']['security_score']:.1f}%{Style.RESET_ALL}")
                    for header in fp_result['security_headers']['headers']:
                        print(f"    - {header}")

                if fp_result['endpoints']:
                    interesting = fp_result['endpoints']['interesting_paths']
                    if interesting:
                        print(f"  Interesting Endpoints: {Fore.YELLOW}{', '.join(interesting)}{Style.RESET_ALL}")

                if fp_result['tech_stack']:
                    stack = fp_result['tech_stack']
                    print("  Tech Stack:")
                    print(f"    Server: {Fore.YELLOW}{stack['server']}{Style.RESET_ALL}")
                    if stack['cms']:
                        print(f"    CMS: {Fore.YELLOW}{stack['cms']}{Style.RESET_ALL}")
                    if stack['framework']:
                        print(f"    Framework: {Fore.YELLOW}{', '.join(stack['framework'])}{Style.RESET_ALL}")

            reporter.scan_data['http_fingerprint'] = http_results

    if args.metadata:
        if not http_ports:
            logger.warning("Metadata analysis requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Detecting service metadata...")
            meta_detector = MetadataDetector(connector, logger=logger)
            metadata_results = {}

            for port in http_ports[:1]:
                logger.info(f"Analyzing metadata on port {port}...")
                meta_result = meta_detector.analyze(target, port)
                metadata_results[port] = meta_result

                print(f"\n{Fore.GREEN}Metadata Analysis:{Style.RESET_ALL}")
                if meta_result['service_type']:
                    print(f"  Service Type: {Fore.YELLOW}{meta_result['service_type']}{Style.RESET_ALL}")
                if meta_result['tech_stack']:
                    tech = meta_result['tech_stack']
                    if tech.get('technologies'):
                        print(f"  Technologies: {Fore.YELLOW}{', '.join(tech['technologies'])}{Style.RESET_ALL}")
                    if tech.get('frameworks'):
                        print(f"  Frameworks: {Fore.YELLOW}{', '.join(tech['frameworks'])}{Style.RESET_ALL}")
                if meta_result['favicon']:
                    print(f"  Favicon Hash: {meta_result['favicon']['hash'][:16]}...")
                    if meta_result['favicon']['match'] != 'Unknown':
                        print(f"  Match: {Fore.GREEN}{meta_result['favicon']['match']}{Style.RESET_ALL}")
                if meta_result['tor2web_detected']:
                    print(f"  {Fore.RED}! Tor2web gateway detected{Style.RESET_ALL}")

            reporter.scan_data['metadata'] = metadata_results

    if adaptive:
        stats = adaptive.get_stats()
        print(f"\n{Fore.CYAN}Adaptive Timing Stats:{Style.RESET_ALL}")
        print(f"  Avg Response Time: {stats['avg_response_time']:.3f}s")
        print(f"  Success Rate: {stats['success_rate'] * 100:.1f}%")
        print(f"  Final Delay: {stats['current_delay']:.3f}s")

    if rotator:
        stats = rotator.get_stats()
        print(f"\n{Fore.CYAN}Circuit Rotation Stats:{Style.RESET_ALL}")
        print(f"  Total Rotations: {stats['total_rotations']}")
        if stats['last_rotation_ago'] > 0:
            print(f"  Last Rotation: {stats['last_rotation_ago']}s ago")

    if args.crawl:
        if not http_ports:
            logger.warning("Crawling requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Crawler mode activated...")
            crawl_results = {}

            for port in http_ports[:1]:
                crawler = DarkWebCrawler(connector, logger=logger, max_depth=args.max_depth, max_pages=args.max_pages)
                logger.info(f"Crawling {target}:{port} (depth: {args.max_depth}, max pages: {args.max_pages})...")
                crawl_result = crawler.crawl_internal(target, port, passive=args.passive_crawl)
                crawl_results[port] = crawl_result

                print(f"\n{Fore.GREEN}Crawl Results:{Style.RESET_ALL}")
                print(f"  Total Pages Discovered: {Fore.YELLOW}{crawl_result['total_pages']}{Style.RESET_ALL}")
                print(f"  Dead Links: {Fore.RED}{len(crawl_result['dead_links'])}{Style.RESET_ALL}")
                print(f"  Soft 404s: {Fore.YELLOW}{len(crawl_result['soft_404s'])}{Style.RESET_ALL}")

                if crawl_result['discovered']:
                    print(f"\n  {Fore.CYAN}Discovered Pages:{Style.RESET_ALL}")
                    for path, info in list(crawl_result['discovered'].items())[:10]:
                        depth = info.get('depth', 0)
                        links = len(info.get('internal_links', []))
                        print(f"    [{depth}] {path} ({links} links)")
                    if len(crawl_result['discovered']) > 10:
                        print(f"    ... and {len(crawl_result['discovered']) - 10} more pages")

                directories = crawler.extract_directories()
                if directories:
                    print(f"\n  {Fore.CYAN}Directory Structure:{Style.RESET_ALL}")
                    for directory in directories[:15]:
                        print(f"    {directory}")

            reporter.scan_data['crawl'] = crawl_results

    https_ports = [port for port in open_ports if port in [443, 8443]]

    if args.tls_fingerprint:
        if not https_ports:
            logger.warning("TLS fingerprinting requested but no HTTPS-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Performing TLS fingerprinting...")
            tls_fp = TLSFingerprinter(connector, logger=logger)
            tls_results = {}

            for port in https_ports:
                logger.info(f"Analyzing TLS on port {port}...")
                tls_result = tls_fp.fingerprint(target, port)
                tls_results[port] = tls_result

                print(f"\n{Fore.GREEN}TLS Analysis for port {port}:{Style.RESET_ALL}")
                if 'error' in tls_result:
                    print(f"  {Fore.RED}Error: {tls_result['error']}{Style.RESET_ALL}")
                    continue

                print(f"  TLS Version: {Fore.YELLOW}{tls_result.get('version', 'Unknown')}{Style.RESET_ALL}")
                if tls_result.get('cipher'):
                    cipher_name, protocol, bits = tls_result['cipher']
                    print(f"  Cipher Suite: {Fore.YELLOW}{cipher_name}{Style.RESET_ALL}")
                    print(f"  Cipher Strength: {bits} bits")

                if tls_result.get('cert'):
                    cert = tls_result['cert']
                    subject = cert.get('subject', {})
                    print(f"\n  {Fore.CYAN}Certificate Info:{Style.RESET_ALL}")
                    print(f"    Subject: {subject.get('commonName', 'N/A')}")
                    print(f"    Issuer: {cert.get('issuer', {}).get('commonName', 'N/A')}")
                    print(f"    Valid Until: {cert.get('notAfter', 'N/A')}")
                    if cert.get('is_self_signed'):
                        print(f"    {Fore.YELLOW}! Self-signed certificate{Style.RESET_ALL}")
                    if tls_result.get('cert_fingerprint'):
                        print(f"    Fingerprint: {tls_result['cert_fingerprint'][:32]}...")

                if tls_result.get('security'):
                    sec = tls_result['security']
                    grade_color = Fore.GREEN if sec['grade'] in ['A', 'B'] else Fore.YELLOW if sec['grade'] == 'C' else Fore.RED
                    print(f"\n  Security Grade: {grade_color}{sec['grade']}{Style.RESET_ALL} ({sec['score']}/100)")
                    if sec['issues']:
                        print(f"  {Fore.RED}Security Issues:{Style.RESET_ALL}")
                        for issue in sec['issues']:
                            print(f"    ! {issue}")

            reporter.scan_data['tls_fingerprint'] = tls_results

    if args.detect_clone:
        if not http_ports:
            logger.warning("Clone detection requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Running clone detection...")
            clone_detector = CloneDetector(connector, logger=logger)
            clone_results = {}

            for port in http_ports[:1]:
                logger.info(f"Analyzing for clones on port {port}...")
                clone_result = clone_detector.detect_clone(target, port)
                clone_results[port] = clone_result

                if clone_result:
                    print(f"\n{Fore.GREEN}Clone Detection Results:{Style.RESET_ALL}")
                    if clone_result['is_likely_clone']:
                        print(f"  {Fore.RED}! Likely clone or mirror detected{Style.RESET_ALL}")
                    if clone_result['matches']:
                        print(f"\n  {Fore.CYAN}Matches Found:{Style.RESET_ALL}")
                        for match in clone_result['matches']:
                            similarity = match['similarity']
                            color = Fore.RED if similarity >= 90 else Fore.YELLOW if similarity >= 75 else Fore.GREEN
                            print(f"    {color}{match['name']}: {similarity}% similar{Style.RESET_ALL}")
                            print(f"      {match['warning']}")
                    else:
                        print(f"  {Fore.GREEN}No known clones detected{Style.RESET_ALL}")

            reporter.scan_data['clone_detection'] = clone_results

    if args.check_deanon:
        if not http_ports:
            logger.warning("Deanonymization checks requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Checking for deanonymization indicators...")
            deanon_detector = DeanonDetector(connector, logger=logger)
            deanon_results = {}

            for port in http_ports[:1]:
                logger.info(f"Analyzing deanonymization risks on port {port}...")
                deanon_result = deanon_detector.analyze(target, port)
                deanon_results[port] = deanon_result

                if 'error' in deanon_result:
                    continue

                print(f"\n{Fore.GREEN}Deanonymization Analysis:{Style.RESET_ALL}")
                risk_color = Fore.RED if deanon_result['risk_level'] in ['CRITICAL', 'HIGH'] else Fore.YELLOW if deanon_result['risk_level'] == 'MEDIUM' else Fore.GREEN
                print(f"  Risk Level: {risk_color}{deanon_result['risk_level']}{Style.RESET_ALL} (Score: {deanon_result['risk_score']})")
                print(f"  Total Issues: {deanon_result['total_issues']}")

                if deanon_result['severity_counts']['CRITICAL'] > 0:
                    print(f"    {Fore.RED}CRITICAL: {deanon_result['severity_counts']['CRITICAL']}{Style.RESET_ALL}")
                if deanon_result['severity_counts']['HIGH'] > 0:
                    print(f"    {Fore.YELLOW}HIGH: {deanon_result['severity_counts']['HIGH']}{Style.RESET_ALL}")
                if deanon_result['severity_counts']['MEDIUM'] > 0:
                    print(f"    MEDIUM: {deanon_result['severity_counts']['MEDIUM']}")

                if deanon_result['issues']:
                    print(f"\n  {Fore.CYAN}Issues Found:{Style.RESET_ALL}")
                    critical_high = [issue for issue in deanon_result['issues'] if issue['severity'] in ['CRITICAL', 'HIGH']]
                    for issue in critical_high[:10]:
                        severity_color = Fore.RED if issue['severity'] == 'CRITICAL' else Fore.YELLOW
                        print(f"    {severity_color}[{issue['severity']}]{Style.RESET_ALL} {issue['description']}")
                        if issue['type'] == 'external_resource':
                            print(f"      -> {issue['value']}")
                    if len(deanon_result['issues']) > 10:
                        print(f"    ... and {len(deanon_result['issues']) - 10} more issues")

            reporter.scan_data['deanon'] = deanon_results

    if args.vuln_scan:
        if not http_ports:
            logger.warning("Vulnerability scanning requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Running vulnerability scans...")
            vuln_scanner = VulnerabilityScanner(connector, logger=logger)

            combined = {'vulnerabilities': [], 'total_found': 0,
                        'severity_counts': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}}
            vuln_results = {}

            for port in http_ports[:1]:
                logger.info(f"Testing for vulnerabilities on port {port}...")
                vuln_result = vuln_scanner.scan(target, port, paths=['/'])
                vuln_results[port] = vuln_result

                combined['vulnerabilities'].extend(vuln_result['vulnerabilities'])
                combined['total_found'] += vuln_result['total_found']
                for sev, count in vuln_result['severity_counts'].items():
                    combined['severity_counts'][sev] += count

                print(f"\n{Fore.GREEN}Vulnerability Scan Results:{Style.RESET_ALL}")
                print(f"  Total Vulnerabilities: {Fore.YELLOW}{combined['total_found']}{Style.RESET_ALL}")

                if combined['severity_counts']['CRITICAL'] > 0:
                    print(f"    {Fore.RED}CRITICAL: {combined['severity_counts']['CRITICAL']}{Style.RESET_ALL}")
                if combined['severity_counts']['HIGH'] > 0:
                    print(f"    {Fore.YELLOW}HIGH: {combined['severity_counts']['HIGH']}{Style.RESET_ALL}")

                if vuln_result['vulnerabilities']:
                    print(f"\n  {Fore.CYAN}Findings:{Style.RESET_ALL}")
                    for finding in vuln_result['vulnerabilities'][:10]:
                        severity_color = Fore.RED if finding['severity'] == 'CRITICAL' else Fore.YELLOW
                        print(f"    {severity_color}[{finding['severity']}]{Style.RESET_ALL} {finding['type']} on {finding['path']}")

            reporter.scan_data['vulnerabilities'] = combined
            reporter.scan_data['vulnerabilities_by_port'] = vuln_results

    if args.intelligence:
        if not http_ports:
            logger.warning("Intelligence gathering requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Gathering intelligence...")
            gatherer = IntelligenceGatherer(connector, logger=logger)
            intel_results = {}

            for port in http_ports[:1]:
                logger.info(f"Extracting intelligence from port {port}...")
                intel_result = gatherer.gather(target, port)
                intel_results[port] = intel_result

                if 'error' in intel_result:
                    continue

                print(f"\n{Fore.GREEN}Intelligence Gathering:{Style.RESET_ALL}")
                crypto = intel_result['crypto_addresses']
                if crypto['total_found'] > 0:
                    print(f"  Crypto Addresses Found: {Fore.YELLOW}{crypto['total_found']}{Style.RESET_ALL}")
                    if crypto['bitcoin']:
                        print(f"    Bitcoin: {', '.join(crypto['bitcoin'][:5])}")
                    if crypto['monero']:
                        print(f"    Monero: {', '.join(crypto['monero'][:5])}")
                pgp = intel_result['pgp_keys']
                if pgp['full_keys'] > 0:
                    print(f"  PGP Keys: {Fore.YELLOW}{pgp['full_keys']}{Style.RESET_ALL}")
                hidden = intel_result['hidden_comments']
                if hidden:
                    print(f"  Interesting Hidden Comments: {Fore.YELLOW}{len(hidden)}{Style.RESET_ALL}")
                js = intel_result['js_obfuscation']
                if js['obfuscated']:
                    print(f"  {Fore.RED}! JavaScript obfuscation detected{Style.RESET_ALL}")

            reporter.scan_data['intelligence'] = intel_results

    if args.dir_brute:
        if not http_ports:
            logger.warning("Directory bruteforce requested but no HTTP-compatible open ports were found")
        else:
            print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
            logger.info("Starting directory bruteforce...")
            bruteforcer = DirectoryBruteforcer(connector, logger=logger)

            custom_wordlist = None
            if args.wordlist:
                try:
                    with open(args.wordlist, 'r', encoding='utf-8') as handle:
                        custom_wordlist = [line.strip() for line in handle if line.strip()]
                except OSError as exc:
                    logger.error(f"Could not read wordlist {args.wordlist}: {exc}")
                    custom_wordlist = None

            dir_results = {}
            for port in http_ports[:1]:
                logger.info(f"Bruteforcing paths on port {port}...")
                dir_result = bruteforcer.bruteforce(
                    target, port, wordlist=custom_wordlist, threads=args.threads if args.threads else 5
                )
                dir_results[port] = dir_result

                print(f"\n{Fore.GREEN}Directory Bruteforce Results:{Style.RESET_ALL}")
                print(f"  Paths Tested: {Fore.YELLOW}{dir_result['total_tested']}{Style.RESET_ALL}")
                print(f"  Found: {Fore.YELLOW}{len(dir_result['found'])}{Style.RESET_ALL}")

                if dir_result['accessible']:
                    print(f"\n  {Fore.CYAN}Accessible:{Style.RESET_ALL}")
                    for item in dir_result['accessible'][:20]:
                        print(f"    [{item['status']}] {item['path']}")
                if dir_result['forbidden']:
                    print(f"\n  {Fore.YELLOW}Forbidden (403):{Style.RESET_ALL}")
                    for item in dir_result['forbidden'][:10]:
                        print(f"    {item['path']}")
                if dir_result['redirects']:
                    print(f"\n  {Fore.CYAN}Redirects:{Style.RESET_ALL}")
                    for item in dir_result['redirects'][:10]:
                        print(f"    [{item['status']}] {item['path']}")

            reporter.scan_data['dir_brute'] = dir_results

    reporter.end_scan()
    print(formatter.format_results_summary(open_ports, len(ports), time.time() - start_time))
    return reporter, formatter


def main():
    args = parse_arguments()
    print(Fore.CYAN + BANNER + Style.RESET_ALL)
    logger = Logger(verbosity=args.verbose)

    if args.diff:
        sys.exit(run_diff(args.diff, logger))

    try:
        apply_scan_profile(args)
        targets = load_targets(args)
    except ValueError as exc:
        logger.error(str(exc))
        sys.exit(1)

    proxy_info = validate_socks_proxy(args.proxy)
    if not proxy_info:
        logger.error(f"Invalid proxy format: {args.proxy}")
        logger.error("Format should be: host:port")
        sys.exit(1)

    socks_host, socks_port = proxy_info

    if len(targets) == 1:
        try:
            reporter, formatter = scan_target(targets[0], args, logger, socks_host, socks_port)
        except ValueError as exc:
            logger.error(str(exc))
            sys.exit(1)
        save_outputs(args, logger, reporter, formatter, targets[0])
        if not args.no_history:
            try:
                ScanStore().save(targets[0], reporter.scan_data)
                logger.info(f"Scan recorded to history (omap.db)")
            except Exception as exc:
                logger.debug(f"Could not record scan history: {exc}")
        return

    if args.output_html or args.output_xml or args.output_normal:
        logger.warning("HTML, XML, and text exports are only written for single-target runs")

    multi_scanner = MultiTargetScanner(
        lambda single_target: scan_target(single_target, args, logger, socks_host, socks_port)[0].scan_data,
        logger=logger
    )
    results = multi_scanner.scan_targets(targets)
    summary = multi_scanner.get_summary()

    print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}Multi-target Summary{Style.RESET_ALL}")
    print(f"Targets processed: {summary['total_targets']}")
    print(f"Successful scans: {summary['successful']}")
    print(f"Failed scans: {summary['failed']}")
    print(f"Success rate: {summary['success_rate']:.1f}%")
    print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")

    if args.output_json:
        logger.info(f"Saving JSON output to {args.output_json}...")
        consolidated = json.dumps({
            'summary': summary,
            'results': results,
        }, indent=2)
        if Reporter().save_to_file(args.output_json, consolidated):
            logger.success(f"JSON output saved to {args.output_json}")
        else:
            logger.error("Failed to save JSON output")

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}[!] Scan interrupted by user{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Fore.RED}[ERROR] {e}{Style.RESET_ALL}")
        sys.exit(1)
