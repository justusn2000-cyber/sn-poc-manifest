#!/usr/bin/env python3
"""
Werkbank-Scanner — lokale Web-App (loopback-only, 127.0.0.1)
Regelwerk: /workspace/werkbank (sinks.txt, fetch-bundle-Logging, 2-rps-Limit,
regelwissen.json-Karten, Prior-Art-Erinnerung).

Quellen: Intigriti (API, Bearer), BugEx (7 Programme), YesWeHack (manuelle URLs).
Nur read-only GETs auf öffentliche Assets. Kein Login, kein Brute-Force.
"""
import hashlib
import json
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone

WERKBANK = os.environ.get("WERKBANK", "/workspace/werkbank")
CASES = os.path.join(WERKBANK, "cases")
PATTERNS = os.path.join(WERKBANK, "patterns", "sinks.txt")
REGELWISSEN = os.path.join(WERKBANK, "v3-audit", "regelwissen.json")

EMBEDDED_PATTERNS = """# LABEL<TAB>regex — Fallback, wenn werkbank/patterns/sinks.txt fehlt
TOKEN-EXFIL\tpostMessage\\([^)]*["'`]*["'`]
OPEN-REDIRECT\t(location\\.(href|replace|assign)\\s*=\\s*[^;]*(location\\.search|query|param|redirect))
URL-PARAM-INTO-DOM\tinnerHTML\\s*[+]?=
EVAL\teval\\(
NEW-FUNCTION\tnew Function\\(
STATE-PARSE\tJSON\\.parse\\([^)]*(state|location)
STATE-RAW\t[\\?\\&](state|return_to|redirect_uri)=
LOCALSTORAGE-TOKEN\tlocalStorage\\.setItem\\(['\"][^'\"]*(token|auth|session)
ATOB-CHAIN\tatob\\(
"""
PORT = int(os.environ.get("PORT", "8777"))
RPS = 2.0  # Prozessregel: max 2 Requests/Sekunde (aus bin/replay)

BUGEX_PROGRAMS = [
    {"name": "BYDFi", "domain": "bydfi.com"},
    {"name": "CoinTR", "domain": "cointr.com"},
    {"name": "Cobo", "domain": "cobo.com"},
    {"name": "HashKey Exchange", "domain": "hashkey.com"},
    {"name": "Ourbit", "domain": "ourbit.com"},
    {"name": "Mexc", "domain": "mexc.com"},
    {"name": "Bitget", "domain": "bitget.com"},
]

_last_req = [0.0]


def throttle():
    wait = 1.0 / RPS - (time.time() - _last_req[0])
    if wait > 0:
        time.sleep(wait)
    _last_req[0] = time.time()


def load_patterns():
    pats = []
    src = PATTERNS if os.path.exists(PATTERNS) else None
    lines = (open(src, encoding="utf-8") if src else EMBEDDED_PATTERNS.splitlines())
    for line in lines:
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        label, _, regex = line.partition("\t")
        if regex:
            pats.append((label, regex))
    return pats


def load_regelwissen():
    if os.path.exists(REGELWISSEN):
        return json.load(open(REGELWISSEN, encoding="utf-8"))
    return {}


def intigriti_key():
    if os.environ.get("INTIGRITI_KEY"):
        return os.environ["INTIGRITI_KEY"]
    for p in (os.path.join(WERKBANK, ".intigriti.key"), "/workspace/.intigriti.key"):
        if os.path.exists(p):
            return open(p).read().strip()
    return None


def http_get(url, headers=None, timeout=20):
    throttle()
    import subprocess
    import tempfile
    hdrfile = tempfile.NamedTemporaryFile(delete=False, suffix=".hdr")
    hdrfile.close()
    cmd = ["curl", "-sS", "-m", str(timeout), "-L", "--max-redirs", "4",
           "-A", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
           "-H", "Accept: */*", "-H", "Accept-Language: en-US,en;q=0.9",
           "-D", hdrfile.name, url]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    p = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
    raw = p.stdout
    hdr_text = open(hdrfile.name, "rb").read().decode("latin-1", errors="replace")
    os.unlink(hdrfile.name)
    hdrs = {}
    for line in hdr_text.splitlines():
        if ":" in line and not line.upper().startswith("HTTP/"):
            k, _, v = line.partition(":")
            hdrs[k.strip().lower()] = v.strip()
    if not raw or not hdrs:
        raise RuntimeError(f"curl-fehler rc={p.returncode} stdout={len(raw)}B stderr={p.stderr.decode(errors='replace')[:120]}")
    return raw, hdrs


def fetch_bundle(url, slug):
    """fetch-bundle-Regel: Bundle laden + SHA256 + Last-Modified loggen."""
    body, hdrs = http_get(url)
    sha = hashlib.sha256(body).hexdigest()
    lm = hdrs.get("Last-Modified", "")
    case_dir = os.path.join(CASES, slug)
    os.makedirs(case_dir, exist_ok=True)
    name = "bundle-" + re.sub(r"[^A-Za-z0-9._-]", "_", url.split("/")[-1] or "index")[:80]
    path = os.path.join(case_dir, name)
    with open(path, "wb") as f:
        f.write(body)
    with open(os.path.join(case_dir, "fetch.log"), "a", encoding="utf-8") as f:
        f.write(f"{datetime.now(timezone.utc).isoformat()}\t{url}\tsha256={sha}\tlast-modified={lm}\t{len(body)}B\n")
    return path, body, {"sha256": sha, "last_modified": lm, "size": len(body)}


def scan_bytes(path, body):
    pats = load_patterns()
    findings = []
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:
        return findings
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, regex in pats:
            m = re.search(regex, line)
            if m:
                findings.append({
                    "label": label,
                    "file": os.path.basename(path),
                    "line": lineno,
                    "match": m.group(0)[:160],
                    "context": line[:200],
                })
    return findings


def ig_programs():
    key = intigriti_key()
    if not key:
        return {"error": "kein Intigriti-Key (env INTIGRITI_KEY oder /workspace/.intigriti.key)"}
    out = []
    offset = 1
    while offset < 400:
        body, _ = http_get(
            f"https://api.intigriti.com/external/researcher/v1/programs?offset={offset}&maxResult=50",
            headers={"Authorization": f"Bearer {key}"},
        )
        recs = json.loads(body).get("records", [])
        if not recs:
            break
        for r in recs:
            b = (r.get("maxBounty") or {}).get("value") or 0
            out.append({
                "handle": r["handle"],
                "name": r["name"],
                "bounty": b,
                "conf": (r.get("confidentialityLevel") or {}).get("value"),
                "status": (r.get("status") or {}).get("value"),
                "id": r["id"],
            })
        offset += 50
    return {"count": len(out), "programs": out}


PAGE = """<!doctype html><html lang="de"><head><meta charset="utf-8">
<title>Werkbank-Scanner</title><style>
body{font-family:ui-monospace,monospace;background:#111;color:#ddd;margin:2rem}
h1{color:#7fd} .card{background:#1b1b1b;border:1px solid #333;padding:1rem;margin:1rem 0;border-radius:8px}
button,input,select,textarea{font-family:inherit;background:#222;color:#eee;border:1px solid #444;padding:.4rem;border-radius:4px}
button{cursor:pointer} button:hover{background:#333}
table{border-collapse:collapse;width:100%} td,th{border:1px solid #333;padding:.3rem .5rem;text-align:left;font-size:.85rem}
.tag{padding:.1rem .4rem;border-radius:3px;background:#433} .hi{background:#633}
.warn{color:#fa0;font-size:.85rem}
</style></head><body>
<h1>Werkbank-Scanner</h1>
<p class="warn">Regelwerk: sinks.txt (10 Kategorien) &middot; 2 rps &middot; SHA256+Last-Modified-Logging &middot;
Nur read-only GETs &middot; <b>Prior-Art-Check Pflicht vor jedem Report</b> &middot; Live-Beweis vor Einreichung.</p>
<div class="card"><b>1) Programmquellen</b>
<p><button onclick="loadPrograms('intigriti')">Intigriti-Programme laden (API)</button>
<button onclick="loadPrograms('bugex')">BugEx-Programme</button></p>
<div id="programs"></div></div>
<div class="card"><b>2) Bundle-Scan</b>
<p>Bundle-URLs (eine pro Zeile, read-only GET, 2 rps):</p>
<textarea id="urls" rows="4" style="width:100%"></textarea>
<p>Case-Slug: <input id="slug" value="manuell"> <button onclick="scan()">Scannen</button></p>
<div id="results"></div></div>
<div class="card"><b>Regelwissen</b><div id="regel"></div></div>
<script>
async function loadPrograms(src){
  const r=await fetch('/api/programs?source='+src);const j=await r.json();
  const el=document.getElementById('programs');
  if(j.error){el.textContent=j.error;return}
  el.innerHTML='<table><tr><th>Programm</th><th>Bounty</th><th>Typ</th><th>Status</th></tr>'+
    j.programs.map(p=>`<tr><td>${p.handle}/${p.name}</td><td>&euro;${p.bounty||0}</td><td>${p.conf||''}</td><td>${p.status||''}</td></tr>`).join('')+'</table>';
}
async function scan(){
  const urls=document.getElementById('urls').value.split('\\n').map(s=>s.trim()).filter(Boolean);
  const slug=document.getElementById('slug').value||'manuell';
  const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({urls,slug})});
  const j=await r.json();
  const el=document.getElementById('results');
  el.innerHTML='<p>'+j.fetched+' Bundle(s) geladen, '+j.findings.length+' Senken-Treffer</p>'+
    '<table><tr><th>Label</th><th>Datei</th><th>Zeile</th><th>Treffer</th></tr>'+
    j.findings.map(f=>`<tr><td class="tag">${f.label}</td><td>${f.file}</td><td>${f.line}</td><td><code>${f.match.replace(/</g,'&lt;')}</code></td></tr>`).join('')+'</table>';
}
fetch('/api/regelwissen').then(r=>r.json()).then(j=>{
  document.getElementById('regel').innerHTML='<pre style="font-size:.75rem">'+JSON.stringify(Object.keys(j),null,1)+'</pre><p class="warn">Karten: '+Object.entries(j).map(([k,v])=>k+' ('+(v.karte?Object.keys(v.karte).length+' Regeln':'-')+')').join(' &middot; ')+'</p>';
});
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index"):
            self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        elif self.path.startswith("/api/regelwissen"):
            self._send(200, json.dumps(load_regelwissen()).encode())
        elif self.path.startswith("/api/programs"):
            src = "intigriti"
            if "source=" in self.path:
                src = self.path.split("source=")[1].split("&")[0]
            if src == "bugex":
                self._send(200, json.dumps({"count": len(BUGEX_PROGRAMS), "programs": BUGEX_PROGRAMS}).encode())
            else:
                self._send(200, json.dumps(ig_programs()).encode())
        else:
            self._send(404, b'{"error":"not found"}')

    def do_POST(self):
        if self.path != "/api/scan":
            self._send(404, b'{"error":"not found"}')
            return
        n = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(n) or b"{}")
        urls = [u for u in (data.get("urls") or []) if u.startswith("http")]
        slug = re.sub(r"[^a-z0-9-]", "-", (data.get("slug") or "manuell").lower())[:40] or "manuell"
        all_findings, fetched, metas = [], 0, []
        for u in urls:
            try:
                path, body, meta = fetch_bundle(u, slug)
                metas.append({"url": u, **meta})
                all_findings.extend(scan_bytes(path, body))
                fetched += 1
            except Exception as e:
                metas.append({"url": u, "error": str(e)[:120]})
        self._send(200, json.dumps({"fetched": fetched, "meta": metas, "findings": all_findings}).encode())

    def log_message(self, fmt, *args):
        print("[scanner]", self.address_string(), fmt % args, flush=True)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Werkbank-Scanner auf http://127.0.0.1:{PORT} (loopback-only, Regelwerk: {WERKBANK})", flush=True)
    srv.serve_forever()
