#!/usr/bin/env python3
# YWH/BugEx Deep Bundle Scanner - read-only GETs, 2 rps, SHA256+Last-Modified logging
# Usage:
#   python3 deepscan.py --source ywh
#   python3 deepscan.py --source ywh --program infomaniak-bug-bounty-program
#   python3 deepscan.py --source bugex --hosts bugex_hosts.json
import argparse, hashlib, json, re, subprocess, sys, time
import urllib.parse

def sha256(b):
    return hashlib.sha256(b).hexdigest()

def curl_get(url, max_bytes=8_000_000):
    p = subprocess.run(["curl", "-s", "--suppress-connect-headers", "-m", "25",
                        "-A", UA, "-D", "-", "--max-filesize", str(max_bytes), url],
                       capture_output=True)
    if p.returncode not in (0, 23, 63) or not p.stdout: return None, {"url": url, "status": 0}
    head, _, body = p.stdout.rpartition(b"\r\n\r\n")
    if not _:
        head, _, body = p.stdout.rpartition(b"\n\n")
    status = 0
    m = re.search(rb"HTTP/\S+\s+(\d+)", head)
    if m: status = int(m.group(1))
    meta = {"url": url, "status": status}
    for line in head.split(b"\r\n"):
        k, _, v = line.partition(b":")
        kb = k.decode("utf-8", "replace").strip().lower()
        if kb == "last-modified": meta["last_modified"] = v.decode("utf-8", "replace").strip()
        elif kb == "etag": meta["etag"] = v.decode("utf-8", "replace").strip()
        elif kb == "content-type": meta["content_type"] = v.decode("utf-8", "replace").strip()
    return body, meta

UA = "Mozilla/5.0 (research; read-only; contact via platform)"
RATE = 0.5  # 2 requests/sec
_cache = {}
lazy_seen = set()

SOURCES = [
    re.compile(r'URLSearchParams\(\s*(?:window\.)?location\.(?:search|hash)'),
    re.compile(r'location\.(?:search|hash|referrer)\b'),
    re.compile(r'document\.referrer'),
    re.compile(r'addEventListener\(\s*["\']message["\']'),
    re.compile(r'window\.name\b'),
    re.compile(r'document\.cookie'),
]
SINKS = [
    ("XSS", re.compile(r'\.(?:innerHTML|outerHTML)\s*[+]?=')),
    ("XSS", re.compile(r'insertAdjacentHTML\s*\(')),
    ("XSS", re.compile(r'document\.write(?:ln)?\s*\(')),
    ("XSS", re.compile(r'dangerouslySetInnerHTML')),
    ("XSS", re.compile(r'\$\([^)]{0,80}\)\.html\(')),
    ("XSS", re.compile(r'\.(?:append|prepend|after|before|replaceWith|wrap|wrapAll|wrapInner)\s*\(\s*[`\'"]\s*<')),
    ("XSS", re.compile(r'srcdoc\s*[=:]')),
    ("XSS", re.compile(r'setAttribute\s*\(\s*["\'](?:srcdoc|href|src)["\']\s*,\s*[a-z$_]')),
    ("REDIRECT", re.compile(r'(?:window\.)?location\.(?:href|assign|replace)\s*[=(]\s*[^"\'\s]')),
    ("REDIRECT", re.compile(r'window\.open\(\s*[a-z$_][\w$.]*\s*[,)]')),
    ("REDIRECT", re.compile(r'location\.hostname\s*=')),
    ("CODEEXEC", re.compile(r'(?<![\w$.])eval\(')),
    ("CODEEXEC", re.compile(r'new\s+Function\(\s*[^"\')]')),
    ("CODEEXEC", re.compile(r'setTimeout\(\s*["\'`]')),
    ("CODEEXEC", re.compile(r'importScripts\s*\(')),
    ("CODEEXEC", re.compile(r'new\s+Worker\s*\(\s*[a-z$_]')),
    ("STORAGE", re.compile(r'(?:local|session)Storage\.setItem\(')),
    ("STORAGE", re.compile(r'document\.cookie\s*=')),
    ("TOKENEXFIL", re.compile(r'(?:token|jwt|apikey|api_key|secret)[^;{}]{0,60}(?:fetch|sendBeacon|\.src\s*=)[^;]{0,80}https?://', re.I)),
]

FP_PATTERNS = [
    re.compile(r'new Function\(\s*["\']return (?:this|globalThis)'),
    re.compile(r'setImmediate|clearImmediate|MessageChannel'),
    re.compile(r'webpackChunk|webpackJsonp|TURBOPACK'),
    re.compile(r'_sentryDebugId|captureMessage|prepareStackTrace|Sentry'),
    re.compile(r'regeneratorRuntime|__forward_ref__|__esModule'),
    re.compile(r'MuiTouchRipple|checkPropTypes|hoistNonReactStatics'),
    re.compile(r'dompurify|DOMPurify|sanitize(?:Position)?Html|createSanitizer'),
]
LIB_HINTS = re.compile(r'(react-dom|react\.production|vue\.runtime|zone\.js|jquery[-.]\d|core-js|regenerator|polyfill|sentry|bootstrap\.bundle|swiper|moment\.js|dayjs)', re.I)

def enum_subdomains(domain, cap=40):
    subs = []
    try:
        d, _ = get("https://crt.sh/?q=%25." + domain + "&output=json", 3_000_000)
        if d:
            for c in json.loads(d):
                for n in (c.get("name_value") or "").split("\n"):
                    n = n.strip().lstrip("*.").lower()
                    if n.endswith("." + domain) and n not in subs:
                        subs.append(n)
    except Exception:
        pass
    return subs[:cap]

LAZY_RE = re.compile(r'["\'`]([^"\'`\s]{4,220}\.js(?:\?[^"\'`\s]*)?)["\'`]')

def extract_lazy_chunks(text, base_url, found):
    out = []
    for m in LAZY_RE.finditer(text):
        if "${" in m.group(1): continue
        u = urllib.parse.urljoin(base_url, m.group(1))
        if u not in found and u not in _cache:
            found.add(u)
            out.append(u)
    return out[:30]

def expand_enum_hosts(hosts, msg=print):
    out = []
    for h in hosts:
        if h.startswith("enum:"):
            dom = h[5:]
            subs = enum_subdomains(dom)
            msg(f"CT-Log-Enumeration {dom}: {len(subs)} Subdomains")
            out += ["https://" + x for x in subs]
        else:
            out.append(h)
    return out

def get(url, max_bytes=8_000_000):
    if url in _cache: return _cache[url]
    try:
        data, meta = curl_get(url, max_bytes)
    except Exception:
        data, meta = None, {"url": url, "status": 0}
    time.sleep(RATE)
    _cache[url] = (data, meta)
    return data, meta

def abs_url(base, href):
    return urllib.parse.urljoin(base, href)

def extract_scripts(html, base):
    urls, seen = [], set()
    for m in re.finditer(r'(?:src|href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', html or ""):
        u = abs_url(base, m.group(1))
        if u not in seen: seen.add(u); urls.append(u)
    return urls

def extract_links(html, base):
    urls, seen = [], set()
    for m in re.finditer(r'<a\s[^>]*href=["\']([^"\'#]+)["\']', html or ""):
        u = abs_url(base, m.group(1))
        p = urllib.parse.urlparse(u)
        if p.scheme in ("http", "https") and p.netloc == urllib.parse.urlparse(base).netloc and u not in seen:
            seen.add(u); urls.append(u)
    return urls

def is_fp(text, pos):
    ctx = text[max(0, pos-300):pos+300]
    if any(p.search(ctx) for p in FP_PATTERNS): return True
    if LIB_HINTS.search(text[:400]): return True
    return False

def analyze(js_url, data, state):
    try: text = data.decode("utf-8", "replace")
    except Exception: return
    h = sha256(data)
    if h in state["seen_hashes"]: return
    state["seen_hashes"].add(h)
    bundle = {"url": js_url, "sha256": h, "sinks": [], "maps": None}
    meta = _cache[js_url][1]
    print(f"  GET {js_url} [{meta.get('status')}] sha256={h[:12]} lm={meta.get('last_modified')}", flush=True)
    if b"sourceMappingURL" in data:
        m = re.search(rb'sourceMappingURL=(\S+?)(?:\s|\*)', data)
        if m:
            map_url = abs_url(js_url, m.group(1).decode())
            md, mm = get(map_url)
            if md: bundle["maps"] = {"url": map_url, "sha256": sha256(md)}
            print(f"    -> sourcemap: {map_url}", flush=True)
    # Sinks
    for cat, rx in SINKS:
        for m in rx.finditer(text):
            pos = m.start()
            if is_fp(text, pos): continue
            snippet = text[max(0, pos-120):pos+160].replace("\n", " ")
            bundle["sinks"].append({"cat": cat, "pos": pos, "snippet": snippet})
    # Taint: Quelle im Fenster +/-1000 Zeichen um Senke UND gemeinsame Variable
    for s in bundle["sinks"]:
        lo, hi = max(0, s["pos"]-1000), s["pos"]+1000
        win = text[lo:hi]
        for srx in SOURCES:
            sm = srx.search(win)
            if sm:
                src_var = re.search(r'[\w$]{1,3}\s*[,;=\s]', win[max(0,sm.start()-8):sm.start()])
                s["taint"] = {"source": srx.pattern, "evidence": win[max(0,sm.start()-60):sm.start()+120].replace("\n", " ")}
                break
        state["all_sinks"].append(s)
    state["bundles"].append(bundle)
    for lu in extract_lazy_chunks(text, js_url, lazy_seen):
        ld, _ = get(lu)
        if ld: analyze(lu, ld, state)
    tainted = [s for s in bundle["sinks"] if s.get("taint")]
    if bundle["sinks"]:
        print(f"    SINKS: {len(bundle['sinks'])} (taint: {len(tainted)})", flush=True)
        for t in tainted[:5]:
            print(f"    TAINT [{t['cat']}] src~sink: {t['snippet'][:110]}", flush=True)

def crawl_host(host, state, depth=1):
    print(f"HOST {host}", flush=True)
    data, meta = get(host)
    if not data: return
    html = data.decode("utf-8", "replace")
    scripts = extract_scripts(html, host)
    for s in scripts[:40]:
        d, m = get(s)
        if d and (".js" in s or "javascript" in (m.get("content_type") or "")):
            analyze(s, d, state)
    if depth >= 1:
        links = extract_links(html, host)
        for l in links[:8]:
            ld, _ = get(l)
            if ld:
                lhtml = ld.decode("utf-8", "replace")
                for s in extract_scripts(lhtml, l)[:15]:
                    d, m = get(s)
                    if d: analyze(s, d, state)
    # manifest + übliche SPA-Pfade
    p = urllib.parse.urlparse(host)
    root = f"{p.scheme}://{p.netloc}/"
    for path in ("manifest.json",):
        d, m = get(abs_url(root, path))
        if d and "json" in (m.get("content_type") or ""):
            try:
                man = json.loads(d)
                for key in ("main", "start_url"):
                    v = man.get(key)
                    if isinstance(v, str) and v.endswith(".js"):
                        sd, _ = get(abs_url(root, v))
                        if sd: analyze(abs_url(root, v), sd, state)
            except Exception: pass

def ywh_programs():
    progs, page = [], 1
    while True:
        d, _ = get(f"https://api.yeswehack.com/programs?page={page}")
        if not d: break
        j = json.loads(d)
        for it in j.get("items", []): progs.append(it["slug"])
        if page >= j["pagination"]["nb_pages"]: break
        page += 1
    return progs


def intigriti_programs_github():
    d, _ = get("https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json", 50_000_000)
    if not d: return {}
    out = {}
    for p in json.loads(d):
        hosts = []
        for t in p.get("targets", {}).get("in_scope", []):
            if t.get("type") != "url": continue
            v = t.get("endpoint") or ""
            if "<" in v or ">" in v or " " in v or not v: continue
            if not v.startswith("http"): v = "https://" + v
            if "*" in v:
                bd = v.split("*")[-1].lstrip(".").split("/")[0]
                dom = urllib.parse.urlparse(v if v.startswith("http") else "https://" + v).netloc
                v = "enum:" + (bd if "." in bd else dom)
            if "." not in urllib.parse.urlparse(v).netloc and not v.startswith("enum:"): continue
            hosts.append(v)
        if hosts: out[p.get("name") or p.get("handle")] = hosts
    return out

def ywh_hosts(slug, state):
    d, _ = get(f"https://api.yeswehack.com/programs/{slug}")
    if not d: return []
    j = json.loads(d)
    hosts = []
    for sc in j.get("scopes", []):
        if sc.get("scope_type") in ("web-application", "web-app", "url") and sc.get("scope") and "." in sc["scope"]:
            v = sc["scope"]
            if not v.startswith("http"): v = "https://" + v
            if "*" in v:
                bd = v.split("*")[-1].lstrip(".").split("/")[0]
                dom = urllib.parse.urlparse(v if v.startswith("http") else "https://" + v).netloc
                v = "enum:" + (bd if "." in bd else dom)
            if "." not in urllib.parse.urlparse(v).netloc and not v.startswith("enum:"): continue
            hosts.append(v)
    return hosts

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["ywh", "bugex", "intigriti"], required=True)
    ap.add_argument("--program")
    ap.add_argument("--hosts", help="bugex/intigriti hosts json file")
    ap.add_argument("--out", default="deepscan_results.json")
    args = ap.parse_args()
    state = {"seen_hashes": set(), "bundles": [], "all_sinks": []}
    programs = {}
    if args.source == "ywh":
        slugs = [args.program] if args.program else ywh_programs()
        print(f"YWH: {len(slugs)} Programme", flush=True)
        for sl in slugs:
            hosts = ywh_hosts(sl, state)
            if not hosts: continue
            print(f"PROGRAMM {sl} ({len(hosts)} Hosts)", flush=True)
            programs[sl] = hosts
            for h in expand_enum_hosts(hosts)[:12]:
                crawl_host(h, state)
    elif args.source == "intigriti":
        hosts_map = intigriti_programs_github()
        print(f"Intigriti (GitHub): {len(hosts_map)} Programme", flush=True)
        print(f"Intigriti: {len(hosts_map)} Programme", flush=True)
        for slug, hosts in hosts_map.items():
            print(f"PROGRAMM {slug} ({len(hosts)} Hosts)", flush=True)
            programs[slug] = hosts
            for h in expand_enum_hosts(hosts)[:12]:
                if not h.startswith("http"): h = "https://" + h
                crawl_host(h, state)
    else:
        hosts_map = json.load(open(args.hosts))
        for slug, hosts in hosts_map.items():
            print(f"PROGRAMM {slug} ({len(hosts)} Hosts)", flush=True)
            programs[slug] = hosts
            for h in expand_enum_hosts(hosts)[:12]:
                if not h.startswith("http"): h = "https://" + h
                crawl_host(h, state)
    out = {"programs": programs, "bundles": state["bundles"]}
    with open(args.out, "w") as f: json.dump(out, f, indent=1)
    sinks = state["all_sinks"]; tainted = [s for s in sinks if s.get("taint")]
    print(f"\nFERTIG: {len(state['bundles'])} Bundles, {len(sinks)} Senken, {len(tainted)} Taint-Ketten", flush=True)

if __name__ == "__main__":
    main()
