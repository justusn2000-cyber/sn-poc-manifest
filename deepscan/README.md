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

## Intigriti

Intigriti keeps its program list behind researcher login (no public API). Export the
in-scope domains of your Intigriti programs into `intigriti_hosts.json`
(see `intigriti_hosts.example.json`) and run:

```bash
python3 deepscan.py --source intigriti --hosts intigriti_hosts.json
# or via the dashboard: source "Intigriti", paste hosts JSON in the textarea
```

Note: since the auto-pull integration, `--source intigriti` fetches all programs and
in-scope URL targets automatically from the daily-updated
`arkadiyt/bounty-targets-data` GitHub dataset; the hosts file is only the fallback.

## Coverage boost (sinks, subdomains, lazy chunks)

- Extended sink set: jQuery DOM manipulation (append/prepend/after/before/replaceWith/wrap with HTML),
  srcdoc, setAttribute src/href/srcdoc with variables, location.assign/replace/hostname,
  importScripts, new Worker, document.cookie writes
- Wildcard scopes (`*.domain`) are now enumerated via certificate-transparency logs (crt.sh,
  capped at 40 subdomains per domain) and each discovered subdomain is crawled
- Lazy chunks: JS URLs referenced inside fetched bundles (webpack runtime maps, dynamic
  imports) are resolved and analyzed recursively (template-literal placeholders skipped)
