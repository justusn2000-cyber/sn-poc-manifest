#!/usr/bin/env python3
# Localhost Web-Scanner for YesWeHack + BugEx (read-only GETs, 2 rps)
# Start:  python3 deepscan_web.py   ->  http://127.0.0.1:8791
import hashlib, json, re, subprocess, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UA = "Mozilla/5.0 (research; read-only; contact via platform)"
RATE = 0.5
_cache = {}
lazy_seen = set()

def sha256(b): return hashlib.sha256(b).hexdigest()

def curl_get(url, max_bytes=8_000_000):
    p = subprocess.run(["curl", "-s", "--suppress-connect-headers", "-m", "25",
                        "-A", UA, "-D", "-", "--max-filesize", str(max_bytes), url],
                       capture_output=True)
    if p.returncode not in (0, 23, 63) or not p.stdout: return None, {"url": url, "status": 0}
    head, _, body = p.stdout.rpartition(b"\r\n\r\n")
    if not _: head, _, body = p.stdout.rpartition(b"\n\n")
    status = 0
    m = re.search(rb"HTTP/\S+\s+(\d+)", head)
    if m: status = int(m.group(1))
    meta = {"url": url, "status": status}
    for line in head.split(b"\r\n"):
        k, _, v = line.partition(b":")
        kb = k.decode("utf-8", "replace").strip().lower()
        if kb == "last-modified": meta["last_modified"] = v.decode("utf-8", "replace").strip()
        elif kb == "content-type": meta["content_type"] = v.decode("utf-8", "replace").strip()
    return body, meta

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
    try: data, meta = curl_get(url, max_bytes)
    except Exception: data, meta = None, {"url": url, "status": 0}
    time.sleep(RATE)
    _cache[url] = (data, meta)
    return data, meta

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

class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.stop = False
        self.log = []
        self.programs = {}
        self.current = None
        self.bundles = []
        self.seen = set()
        self.started = None
    def msg(self, line):
        with self.lock:
            self.log.append(f"{time.strftime('%H:%M:%S')} {line}")
            if len(self.log) > 3000: self.log = self.log[-2000:]
    def snap(self):
        with self.lock:
            sinks = sum(len(b["sinks"]) for b in self.bundles)
            tainted = sum(1 for b in self.bundles for s in b["sinks"] if s.get("taint"))
            return {"running": self.running, "current": self.current, "started": self.started,
                    "programs": self.programs, "nb_programs": len(self.programs),
                    "bundles": self.bundles, "nb_sinks": sinks, "nb_taint": tainted,
                    "log": self.log[-200:]}

S = State()

def analyze(js_url, data):
    try: text = data.decode("utf-8", "replace")
    except Exception: return
    h = sha256(data)
    if h in S.seen: return
    S.seen.add(h)
    bundle = {"url": js_url, "sha256": h, "lm": _cache[js_url][1].get("last_modified"), "sinks": [], "maps": None}
    S.msg(f"GET {js_url} sha256={h[:12]}")
    if b"sourceMappingURL" in data:
        m = re.search(rb'sourceMappingURL=(\S+?)(?:\s|\*)', data)
        if m:
            mu = urllib.parse.urljoin(js_url, m.group(1).decode())
            md, _ = get(mu)
            if md:
                bundle["maps"] = mu
                S.msg(f"  sourcemap gefunden: {mu}")
    for cat, rx in SINKS:
        for m in rx.finditer(text):
            pos = m.start()
            ctx = text[max(0, pos-300):pos+300]
            if any(p.search(ctx) for p in FP_PATTERNS): continue
            if LIB_HINTS.search(text[:400]): continue
            bundle["sinks"].append({"cat": cat, "pos": pos,
                "snippet": text[max(0, pos-120):pos+160].replace("\n", " ")})
    for s in bundle["sinks"]:
        win = text[max(0, s["pos"]-1000):s["pos"]+1000]
        for srx in SOURCES:
            sm = srx.search(win)
            if sm:
                s["taint"] = srx.pattern
                break
    with S.lock: S.bundles.append(bundle)
    if bundle["sinks"]:
        t = sum(1 for s in bundle["sinks"] if s.get("taint"))
        S.msg(f"  Senken: {len(bundle['sinks'])}, Taint: {t}")
        for s in bundle["sinks"]:
            if s.get("taint"):
                S.msg(f"  KETTE [{s['cat']}] {s['snippet'][:100]}")
    for lu in extract_lazy_chunks(text, js_url, lazy_seen):
        ld, _ = get(lu)
        if ld: analyze(lu, ld)

def crawl_host(host):
    S.msg(f"HOST {host}")
    data, meta = get(host)
    if not data: return
    html = data.decode("utf-8", "replace")
    scripts, seen = [], set()
    for m in re.finditer(r'(?:src|href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', html):
        u = urllib.parse.urljoin(host, m.group(1))
        if u not in seen: seen.add(u); scripts.append(u)
    for s in scripts[:40]:
        d, m = get(s)
        if d and (".js" in s or "javascript" in (m.get("content_type") or "")):
            analyze(s, d)
            if S.stop: return
    links = []
    for m in re.finditer(r'<a\s[^>]*href=["\']([^"\'#]+)["\']', html):
        u = urllib.parse.urljoin(host, m.group(1))
        if urllib.parse.urlparse(u).netloc == urllib.parse.urlparse(host).netloc and u not in seen:
            seen.add(u); links.append(u)
    for l in links[:8]:
        if S.stop: return
        ld, _ = get(l)
        if not ld: continue
        lhtml = ld.decode("utf-8", "replace")
        for m2 in re.finditer(r'(?:src|href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', lhtml):
            u = urllib.parse.urljoin(l, m2.group(1))
            if u not in seen:
                seen.add(u)
                d, mm = get(u)
                if d: analyze(u, d)
                if S.stop: return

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

def ywh_hosts(slug):
    d, _ = get(f"https://api.yeswehack.com/programs/{slug}")
    if not d: return []
    hosts = []
    for sc in json.loads(d).get("scopes", []):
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

def scan_worker(source, program, bugex_hosts):
    try:
        hosts_map = bugex_hosts
        if source == "ywh":
            slugs = [program] if program else ywh_programs()
            S.msg(f"YesWeHack: {len(slugs)} Programme geladen")
            for sl in slugs:
                if S.stop: break
                with S.lock: S.current = sl
                hosts = ywh_hosts(sl)
                if not hosts: continue
                S.msg(f"Programm {sl} ({len(hosts)} Hosts)")
                with S.lock: S.programs[sl] = hosts
                for h in expand_enum_hosts(hosts, msg=S.msg)[:12]:
                    if S.stop: break
                    crawl_host(h)
        else:
            hosts_map = intigriti_programs_github() if source == "intigriti" else bugex_hosts
            S.msg(f"{source}: {len(hosts_map)} Programme geladen")
            for slug, hosts in hosts_map.items():
                if S.stop: break
                with S.lock: S.current = slug
                S.msg(f"Programm {slug} ({len(hosts)} Hosts)")
                with S.lock: S.programs[slug] = hosts
                for h in expand_enum_hosts(hosts, msg=S.msg)[:12]:
                    if S.stop: break
                    if not h.startswith("http"): h = "https://" + h
                    crawl_host(h)
        with open("deepscan_results.json", "w") as f:
            json.dump({"programs": S.programs, "bundles": S.bundles}, f, indent=1)
        S.msg("FERTIG - Ergebnisse in deepscan_results.json")
    except Exception as e:
        S.msg(f"FEHLER: {e}")
    finally:
        with S.lock:
            S.running = False; S.current = None

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>DeepScan</title>
<style>body{font-family:ui-monospace,monospace;background:#111;color:#cde;margin:20px;font-size:13px}
h1{font-size:16px}button,select,textarea{font-family:inherit;font-size:13px;background:#222;color:#cde;border:1px solid #444;padding:6px 12px;border-radius:4px;cursor:pointer}
textarea{width:60%;height:70px;display:block;margin:8px 0}
.row{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:10px 0}
#log{background:#000;border:1px solid #333;padding:10px;height:300px;overflow-y:auto;white-space:pre-wrap;margin-top:12px}
table{border-collapse:collapse;margin-top:12px;width:100%}td,th{border:1px solid #333;padding:3px 7px;text-align:left;vertical-align:top}
th{background:#1b1b1b}.kette{color:#ffd479}.sink{color:#8ab4f8}.ok{color:#7ee787}.dim{color:#777}
#stats{margin-top:12px}</style></head><body>
<h1>DeepScan &mdash; YesWeHack + BugEx (read-only, 2 rps, localhost only)</h1>
<div class="row">
<select id="source"><option value="ywh">YesWeHack (alle Programme)</option><option value="bugex">BugEx (Hosts unten)</option><option value="intigriti">Intigriti (automatisch via GitHub)</option></select>
<input id="program" placeholder="optional: einzelner YWH-slug" style="background:#222;color:#cde;border:1px solid #444;padding:6px">
<button onclick="start()">Scan starten</button>
<button onclick="stop()">Stop</button>
<button onclick="save()">Ergebnisse speichern (JSON)</button>
</div>
<textarea id="bugex" placeholder='BugEx/Intigriti-Hosts als JSON: {"programm-slug":["https://www.firma.com"],"anderes":["https://app.firma2.com"]}'></textarea>
<div id="stats"></div><div id="programs"></div><div id="log"></div>
<script>
async function poll(){const r=await fetch('/api/state');const s=await r.json();
document.getElementById('stats').innerHTML=
`<b>Status:</b> ${s.running?'<span class="ok">läuft</span>':'gestoppt'} ${s.current?'&mdash; aktuell: <b>'+s.current+'</b>':''}<br>
<b>Programme:</b> ${s.nb_programs} &nbsp; <b>Bundles:</b> ${s.bundles.length} &nbsp; <b>Senken:</b> ${s.nb_sinks} &nbsp; <b>Ketten:</b> <span class="kette">${s.nb_taint}</span>`;
let h='<table><tr><th>Programm</th><th>Hosts</th><th>Bundles</th><th>Senken</th><th>Ketten</th></tr>';
for(const[p,hosts]of Object.entries(s.programs)){const bs=s.bundles.filter(b=>hosts.some(hh=>b.url&&b.url.startsWith(hh.replace(/\\/$/,''))));h+=`<tr><td>${p}</td><td>${hosts.length}</td><td>${bs.length}</td><td>${bs.reduce((a,b)=>a+b.sinks.length,0)}</td><td><span class="kette">${bs.reduce((a,b)=>a+b.sinks.filter(x=>x.taint).length,0)}</span></td></tr>`}
h+='</table>';document.getElementById('programs').innerHTML=h;
const log=document.getElementById('log');log.textContent=s.log.join('\\n');log.scrollTop=log.scrollHeight;}
setInterval(poll,2000);poll();
async function start(){let body={source:document.getElementById('source').value};
const p=document.getElementById('program').value.trim();if(p)body.program=p;
const bx=document.getElementById('bugex').value.trim();if(bx)body.bugex=JSON.parse(bx);
await fetch('/api/start',{method:'POST',body:JSON.stringify(body)})}
async function stop(){await fetch('/api/stop')}
async function save(){window.open('/api/results')}
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers(); self.wfile.write(PAGE.encode())
        elif self.path == "/api/state":
            body = json.dumps(S.snap()).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(body)
        elif self.path == "/api/results":
            body = json.dumps({"programs": S.programs, "bundles": S.bundles}, indent=1).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", "attachment; filename=deepscan_results.json")
            self.end_headers(); self.wfile.write(body)
        else:
            self.send_error(404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode() if n else "{}"
        if self.path == "/api/start":
            if S.running:
                self.send_response(409); self.end_headers(); self.wfile.write(b'{"error":"laeuft schon"}'); return
            try: req = json.loads(raw)
            except Exception: req = {}
            with S.lock:
                S.running = True; S.stop = False; S.log = []; S.programs = {}; S.bundles = []; S.seen = set(); S.current = None
            threading.Thread(target=scan_worker, args=(req.get("source", "ywh"), req.get("program"),
                                                      req.get("bugex") or {}), daemon=True).start()
            self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok":true}')
        elif self.path == "/api/stop":
            with S.lock: S.stop = True
            self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok":true}')
        else:
            self.send_error(404)
    def log_message(self, *a): pass

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 8791), H)
    print("DeepScan laeuft auf http://127.0.0.1:8791  (Ctrl+C zum Beenden)")
    srv.serve_forever()
