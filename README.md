<div align="center">

**Tor Network Scanner**

*Port Scanning • OS Fingerprinting • HTTP Analysis • Internal Crawling • TLS Analysis • Clone Detection • Deanonymization Auditing*

</div>

---

## Features

### 1. Internal Crawler (`--crawl`)
Full internal spidering for .onion sites:
- Extracts all links (href, JS redirects, meta refresh)
- Detects directory structures
- Finds sub-pages and hidden admin paths  
- Identifies dead links & soft 404s
- **Passive mode** (`--passive-crawl`): HEAD requests only for stealth

### 2. TLS Fingerprinting (`--tls-fingerprint`)
Complete TLS analysis through Tor:
- Cipher suite enumeration
- TLS version detection (TLS 1.0/1.1/1.2/1.3)
- Certificate metadata extraction
- Self-signed certificate detection
- Weak crypto warnings (RC4, DES, MD5, etc.)
- Security grading (A-F score)

### 3. Mirror/Clone Detection (`--detect-clone`)
Detect phishing clones and mirrors:
- Body fingerprint hashing (SHA-256)
- Asset similarity scoring (0-100%)
- Favicon hash matching
- Page structure comparison  

### 4. Passive Deanonymization Indicators (`--check-deanon`)
Security auditing for hidden services:
- Misconfigured header detection
- IP leak detection (finds exposed public IPs)
- Email leak detection
- Absolute clearnet URL detection
- External resource detection (CDNs, tracking pixels, external JS)
- Risk scoring: CRITICAL/HIGH/MEDIUM/LOW


## Installation

```bash
cd path\to\project
pip install -r requirements.txt
```

**Requirements:**
- Python 3.8+
- Tor (port 9050)
- Tor ControlPort (port 9051) for circuit rotation

---

## Usage

### Internal Crawling

**Basic crawl:**
```bash
python omap.py --crawl example.onion
```

**Deep crawl with custom depth:**
```bash
python omap.py --crawl --max-depth 5 --max-pages 200 example.onion
```

**Stealth crawl (HEAD requests only):**
```bash
python omap.py --crawl --passive-crawl example.onion
```

**Example Output:**
```
Crawler mode activated...
Crawl Results:
  Total Pages Discovered: 47
  Dead Links: 3
  Soft 404s: 2

  Discovered Pages:
    [0] / (12 links)
    [1] /products (8 links)
    [1] /login (2 links)
    [2] /admin (5 links)
    [2] /api/docs (0 links)

  Directory Structure:
    /
    /products/
    /admin/
    /api/
```

---

### TLS Fingerprinting

**Analyze TLS on HTTPS port:**
```bash
python omap.py --tls-fingerprint -p 443 example.onion
```

**Example Output:**
```
TLS Analysis for port 443:
  TLS Version: TLSv1.3
  Cipher Suite: ECDHE-RSA-AES256-GCM-SHA384
  Cipher Strength: 256 bits

  Certificate Info:
    Subject: example.onion
    Issuer: Self-Signed
    Valid Until: Dec 31 23:59:59 2025 GMT
    Self-Signed Certificate
    Fingerprint: 3a4b5c6d7e8f9a0b1c2d3e4f...

  Security Grade: B (85/100)
  Security Issues:
    - Self-signed certificate detected
```

---

### Clone/Mirror Detection

**Detect if site is a phishing clone:**
```bash
python omap.py --detect-clone example.onion
```

**Example Output:**
```
Clone Detection Results:
  WARNING: Likely clone/mirror detected!

  Matches Found:
    Original Market: 92% similar
      CRITICAL: This site matches 92% with Original Market
    
    Similar Forum: 78% similar
      HIGH: This site matches 78% with Similar Forum
```

---

### Deanonymization Audit

**Check for security leaks:**
```bash
python omap.py --check-deanon example.onion
```

**Example Output:**
```
Deanonymization Analysis:
  Risk Level: HIGH (Score: 45)
  Total Issues: 12
    CRITICAL: 2
    HIGH: 5
    MEDIUM: 5

  Issues Found:
    [CRITICAL] Public IP address 203.0.113.42 found in page content
    [HIGH] External script loaded from cdn.clearnetsite.com (deanonymization risk!)
      → https://cdn.clearnetsite.com/analytics.js
    [HIGH] External image loaded from tracker.example.com (deanonymization risk!)
      → https://tracker.example.com/pixel.gif
    [MEDIUM] Email address admin@example.com exposed in content
    [MEDIUM] Absolute clearnet URL referencing example.com
```

---

## Full Scan Commands

**Complete scan with all features:**
```bash
python omap.py -sV -O --http-fingerprint --metadata --adaptive --rotate-circuit 30 --crawl --max-depth 3 --tls-fingerprint --detect-clone --check-deanon example.onion
```

This includes:
- Service detection
- OS fingerprinting  
- HTTP deep analysis
- Metadata extraction
- Adaptive speed control
- Circuit rotation
- Full site crawling
- TLS security analysis
- Clone/phishing detection
- Deanonymization audit

**Quick Audit Scan:**
```bash
python omap.py --check-deanon --tls-fingerprint --detect-clone example.onion
```

**Intelligence Gathering:**
```bash
python omap.py -sV --metadata --crawl --max-depth 2 example.onion
```

---

## Command-Line Reference

### Options

| Option | Description |
|--------|-------------|
| `--crawl` | Internal crawler mode |
| `--max-depth N` | Maximum crawl depth (default: 2) |
| `--max-pages N` | Maximum pages to crawl (default: 50) |
| `--passive-crawl` | Use HEAD requests only (stealth) |
| `--tls-fingerprint` | TLS cipher/certificate analysis |
| `--detect-clone` | Detect phishing clones/mirrors |
| `--check-deanon` | Check for deanonymization indicators |

### Advanced Options

| Option | Description |
|--------|-------------|
| `-O, --os-detect` | OS fingerprinting |
| `--http-fingerprint` | Deep HTTP analysis |
| `--metadata` | Hidden service metadata |
| `--adaptive` | Adaptive timing (auto-speed) |
| `--rotate-circuit N` | Rotate circuit every N ports |

### Core Options

| Option | Description |
|--------|-------------|
| `-p PORTS` | Port specification |
| `-sS` | Stealth scan |
| `-sA` | Aggressive scan |
| `-sV` | Service detection |
| `-oJ FILE` | JSON output |
| `-oX FILE` | XML output |

---

## Real-World Scenarios

### Scenario 1: Marketplace Security Audit
```bash
python omap.py -sV --check-deanon --tls-fingerprint --detect-clone marketplace.onion
```
Check if marketplace is legitimate, secure, and not leaking data.

### Scenario 2: Forum Intelligence Gathering
```bash
python omap.py --crawl --max-depth 3 --metadata forum.onion
```
Map forum structure, find hidden sections, identify tech stack.

### Scenario 3: Complete Reconnaissance
```bash
python omap.py -sV -O --http-fingerprint --crawl --adaptive target.onion
```
Full intelligence gathering with adaptive speed.

### Scenario 4: Clone Review
```bash
python omap.py --detect-clone suspicious-market.onion
```
Determine if site is a phishing clone of known marketplace.

---

## Technical Details

### Crawler Algorithm
1. **Link Extraction**: Parses HTML for `<a>`, `<link>`, `<script>`, `<img>`, `<iframe>`
2. **JS Redirect Detection**: Regex finds `window.location`, `location.href`, `document.location`
3. **Meta Refresh**: Extracts `<meta http-equiv="refresh">` redirects
4. **BFS Traversal**: Breadth-first search up to max depth
5. **Dead Link Detection**: Tracks 404s and connection failures
6. **Soft 404 Detection**: Heuristic analysis for fake 404 pages

### TLS Fingerprinting Process
1. **SOCKS5 → TLS**: Routes through Tor, wraps with SSL
2. **Cipher Enumeration**: Tests common cipher suites
3. **Certificate Extraction**: Gets cert in binary + parsed form
4. **Self-Signed Check**: Compares Subject vs Issuer
5. **Security Scoring**: Weighted algorithm (TLS version 30%, ciphers 40%, cert validity 30%)

### Clone Detection Methodology
1. **Body Hash**: SHA-256 of entire page content
2. **Structural Features**: Form count, link count, script count, meta tags, class/ID names
3. **Similarity Scoring**: 60% body similarity + 40% feature similarity
4. **Jaccard Index**: For set-based features (classes, IDs)
5. **Threshold**: 70%+ similarity = suspicious, 90%+ = critical

### Deanonymization Detection
1. **Header Analysis**: Checks for `X-Real-IP`, `X-Forwarded-For`, `Via`
2. **IP Extraction**: Regex finds IPv4 addresses, filters private ranges
3. **Email Extraction**: Regex captures email addresses
4. **URL Parsing**: Finds absolute clearnet URLs
5. **Resource Detection**: Parses `<script>`, `<link>`, `<img>` for external domains
6. **Risk Scoring**: CRITICAL×10 + HIGH×5 + MEDIUM×2 + LOW×1

---

## Project Structure

```
project/
├── omap.py                      # Main CLI
├── core/
│   ├── tor_connector.py         # SOCKS5 connectivity
│   ├── port_scanner.py          # Port scanning
│   ├── service_detector.py      # Service detection
│   ├── os_fingerprint.py        # OS fingerprinting
│   ├── adaptive_timing.py       # Adaptive timing
│   ├── metadata_detector.py     # Metadata detection
│   ├── http_fingerprint.py      # HTTP fingerprinting
│   ├── circuit_rotation.py      # Circuit rotation
│   ├── crawler.py               # Internal crawler
│   ├── tls_fingerprint.py       # TLS analysis
│   ├── clone_detector.py        # Clone detection
│   └── deanon_detector.py       # Deanon auditing
├── data/
├── output/
├── utils/
└── config/
```

---

## Performance

| Metric | Value |
|--------|-------|
| Total Features | 12 |
| Scan Speed | Adaptive (0.05s - 3.0s per port) |
| Crawl Speed | ~2-5 pages/second |
| TLS Analysis Time | ~2-3 seconds per port |
| Clone Detection | ~5-10 seconds per site |
| Deanon Audit | ~3-5 seconds per page |

---

## Key Features

- Full .onion site crawling  
- Clone/phishing detection  
- Passive deanonymization auditing  
- TLS fingerprinting through Tor  
- Adaptive timing (learns optimal speed)  
- Circuit rotation for anonymity  

---

## Legal & Ethical Use

This tool is intended for:
- Security research (authorized)
- Penetration testing (with permission)
- Defensive security auditing
- Educational purposes

**Not for:**
- Unauthorized scanning
- Malicious activities
- Privacy violations
- Illegal activities

**Always obtain explicit permission before scanning any .onion service.**

---

## FAQ

**Q: Can this detect phishing clones?**  
A: Yes. Body fingerprinting and structural analysis can detect clones with 70%+ similarity.

**Q: Does the crawler respect robots.txt?**  
A: No, but `--passive-crawl` minimizes impact.

**Q: How accurate is deanonymization detection?**  
A: Accurate for common mistakes like external resources, IP leaks, and header misconfigurations.

**Q: Can I use all features at once?**  
A: Yes, but expect longer scan times.

---
