# YWH/BugEx Deep Bundle Scanner

Read-only JavaScript-Bundle-Scanner for YesWeHack and BugEx bug bounty programs.

## Usage

```bash
# All public YesWeHack programs (auto scope via api.yeswehack.com)
python3 deepscan.py --source ywh

# Single program
python3 deepscan.py --source ywh --program infomaniak-bug-bounty-program

# BugEx programs via hosts file (copy bugex_hosts.example.json, fill hosts)
python3 deepscan.py --source bugex --hosts bugex_hosts.json
```

Output: terminal log + `deepscan_results.json` (bundles with SHA256, Last-Modified, sinks and taint evidence).

## Rules of engagement

- Read-only GETs only, 2 requests/sec
- SHA256 + Last-Modified logging for every bundle
- Source-map discovery (`sourceMappingURL`)
- False-positive filters for framework noise (Sentry, webpack headers, polyfills, DOMPurify)
- Taint heuristic: chain only if an attacker-controllable source
  (URLSearchParams, location.hash, postMessage, ...) appears within
  +/-1000 chars of a sink

## Dependencies

Python 3.8+ and curl. Nothing else.

## Web Dashboard (localhost only)

```bash
python3 deepscan/deepscan_web.py
# open http://127.0.0.1:8791
```

- Live dashboard: programs, hosts, bundles (SHA256 + Last-Modified), sinks, taint chains, scrolling log
- Start/Stop per button, single-program or full YesWeHack run
- BugEx: paste hosts JSON into the dashboard textarea
- Results downloadable as JSON from the UI
- Server binds to 127.0.0.1 only - no external access
