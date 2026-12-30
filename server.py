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

import threading
from collections import deque

_last_req = [0.0]
EVENTS = deque(maxlen=400)
EV_LOCK = threading.Lock()
EV_ID = [0]


def event(msg, kind="info"):
    with EV_LOCK:
        EV_ID[0] += 1
        EVENTS.append({"id": EV_ID[0], "ts": datetime.now(timezone.utc).strftime("%H:%M:%S"), "kind": kind, "msg": msg})


AUTOSTATE = {"running": False, "progress": [], "started": None, "done": 0, "total": 0}


def _registrable(host):
    parts = host.rstrip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts[-2:])
    if parts[-2] in ("co", "gouv", "com", "org") and parts[-1] in ("uk", "fr", "tr", "au", "za"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


ALL_PLATFORMS_CANDIDATES = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "all-platforms.json"),
    "/workspace/targets/all-platforms.json",
]


def build_registry():
    """Alle Programme aller Plattformen aus all-platforms.json (echte Scopes)."""
    orgs = []
    ap_path = next((p for p in ALL_PLATFORMS_CANDIDATES if os.path.exists(p)), None)
    if ap_path:
        for p in json.load(open(ap_path)):
            slug = re.sub(r"[^a-z0-9-]+", "-", p["program"].lower())[:60].strip("-")
            orgs.append({
                "org": slug,
                "program": p["program"],
                "platform": p["platform"],
                "max_bounty": p.get("max_bounty") or 0,
                "hosts": p["hosts"][:12],
            })
    else:
        for p in BUGEX_PROGRAMS:
            orgs.append({"org": re.sub(r"[^a-z0-9-]+", "-", p["name"].lower()), "program": p["name"],
                         "platform": "bugex", "max_bounty": 0, "hosts": ["www." + p["domain"]]})
    return orgs


_SOURCES_JS = [
    re.compile(r"location\.search|URLSearchParams|getQueryParam|getQueryVariable|parseQueryString|params\.get\(", re.I),
    re.compile(r"location\.hash|document\.referrer|postMessage|window\.name\s*[=|]", re.I),
]
_SINKS_JS = [
    re.compile(r"\.innerHTML\s*[+]?=|insertAdjacentHTML\(|document\.write\(", re.I),
    re.compile(r"location\.(?:href|replace|assign)\s*=|window\.open\(", re.I),
    re.compile(r"\beval\(|new Function\(", re.I),
    re.compile(r"localStorage\.setItem\([^)]*(?:token|auth|session)", re.I),
    re.compile(r"\.src\s*=\s*[^;]{0,60}(?:param|query|search)", re.I),
]
_KETTE_ID = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{2,30}")
_STOPWORT = {
    "var", "let", "const", "function", "return", "this", "window", "document", "self",
    "value", "null", "length", "new", "void", "object", "promise", "error", "children",
    "classname", "apply", "catch", "arguments", "defineproperty", "indexof", "type",
    "name", "call", "next", "done", "true", "false", "undefined", "array", "string",
    "parse", "stringify", "push", "slice", "prototype", "constructor", "bind", "then",
    "undefined", "hasownproperty", "tostring", "typeof", "instanceof", "currentscript",
    "turbopack", "globalthis", "require", "module", "exports", "default", "data",
}


def chain_analysis(text):
    """KI-Ketten: NUR angreiferkontrollierte Quellen (URL-Params/Hash/Referrer/postMessage),
    verkettet mit Senken im selben File über spezifische geteilte Bezeichner."""
    lines = text.splitlines()
    src_hits, sink_hits = [], []
    for i, ln in enumerate(lines):
        if any(rx.search(ln) for rx in _SOURCES_JS):
            src_hits.append((i, ln))
        for j, rx in enumerate(_SINKS_JS):
            if rx.search(ln):
                sink_hits.append((i, ln, j))
    chains = []
    for i, sln, j in sink_hits[:200]:
        sink_ids = set(_KETTE_ID.findall(sln[:400]))
        for k, srcln in src_hits[:200]:
            if not (-40 <= i - k <= 40):
                continue
            shared = sink_ids & set(_KETTE_ID.findall(srcln[:400]))
            shared = {w for w in shared if w.lower() not in _STOPWORT and not w.lower().startswith("location")}
            if shared:
                chains.append({
                    "sink_line": i + 1, "source_line": k + 1,
                    "sink": sln[:160], "source": srcln[:120],
                    "shared_ids": sorted(shared)[:6],
                    "owasp": ["A03-XSS", "A01-Redirect", "A03-CodeExec", "A09-Storage", "A03-ScriptSrc"][j],
                })
                break
    return chains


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
    event(f"GET {url}", "fetch")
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


def scan_org(org, slug=None, max_bundles=6):
    """Eine Org: Homepage -> Bundles -> Sink-Scan + Ketten. Nur read-only GETs."""
    slug = slug or ("auto-" + re.sub(r"[^a-z0-9-]", "-", org["org"].lower()))
    case_dir = os.path.join(CASES, slug)
    os.makedirs(case_dir, exist_ok=True)
    result = {"org": org["org"], "bundles": 0, "findings": [], "chains": [], "errors": []}
    for host in org["hosts"]:
        if result["bundles"] >= max_bundles:
            break
        try:
            path, body, _ = fetch_bundle(f"https://{host}/", slug)
        except Exception as e:
            result["errors"].append(f"{host}: {str(e)[:80]}")
            continue
        if len(body) < 500 or b"<" not in body[:2000]:
            continue
        refs = set(re.findall(r'(?:src|href)="([^"]+\.js[^"]*)"', body.decode("utf-8", errors="replace")))
        picked = []
        for r in sorted(refs):
            if re.search(r"gtm|analytics|cookie|consent|recaptcha|sentry|jquery|youtube|facebook", r, re.I):
                continue
            url = r if r.startswith("http") else f"https://{host}/{r.lstrip('/')}"
            picked.append(url)
        for u in picked[: max_bundles - result["bundles"]]:
            try:
                p2, b2, _ = fetch_bundle(u, slug)
                f2 = scan_bytes(p2, b2)
                c2 = chain_analysis(b2.decode("utf-8", errors="replace"))
                result["findings"].extend(f2)
                result["chains"].extend(c2)
                result["bundles"] += 1
                if f2:
                    by = {}
                    for x in f2:
                        by[x["label"]] = by.get(x["label"], 0) + 1
                    event(f"TREFFER {result['org']}: {', '.join(f'{k}×{v}' for k, v in by.items())}", "hit")
                for ch in c2:
                    event(f"KETTE {result['org']} [{ch['owasp']}] Quelle Z{ch['source_line']} → Senke Z{ch['sink_line']}: {ch['sink'][:70]}", "chain")
            except Exception as e:
                result["errors"].append(f"{u[:60]}: {str(e)[:60]}")
    with open(os.path.join(case_dir, "scan.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    return result


def auto_scan_loop():
    """Alle Orgs, sequenziell, niedrige Rate (throttle gilt pro fetch)."""
    try:
        orgs = build_registry()
        AUTOSTATE.update(running=True, total=len(orgs), done=0, progress=[], started=datetime.now(timezone.utc).isoformat())
        event(f"AUTO-SCAN gestartet: {len(orgs)} Programme, 1 rps", "start")
        for org in orgs:
            event(f"→ Programm: {org['org']} ({org['platform']}, {len(org['hosts'])} Hosts)", "org")
            r = scan_org(org)
            AUTOSTATE["progress"].append({"org": r["org"], "bundles": r["bundles"], "findings": len(r["findings"]), "chains": len(r["chains"])})
            AUTOSTATE["done"] += 1
            flag = ""
            if r["chains"]:
                flag = "  <<< KETTEN!"
            event(f"✓ {r['org']}: {r['bundles']} Bundles, {len(r['findings'])} Senken, {len(r['chains'])} Ketten{flag}", "done" if not flag else "chain")
            print(f"[auto] {r['org']}: {r['bundles']} Bundles, {len(r['findings'])} Senken, {len(r['chains'])} Ketten{flag}", flush=True)
    except Exception as e:
        AUTOSTATE["progress"].append({"org": "FATAL", "error": str(e)[:200]})
    finally:
        AUTOSTATE["running"] = False
        AUTOSTATE["finished"] = datetime.now(timezone.utc).isoformat()


PAGE = """<!doctype html><html lang="de"><head><meta charset="utf-8">
<title>Werkbank-Scanner</title><style>
body{font-family:ui-monospace,monospace;background:#111;color:#ddd;margin:2rem}
h1{color:#7fd} .card{background:#1b1b1b;border:1px solid #333;padding:1rem;margin:1rem 0;border-radius:8px}
button,input,select,textarea{font-family:inherit;background:#222;color:#eee;border:1px solid #444;padding:.4rem;border-radius:4px}
button{cursor:pointer} button:hover{background:#333}
table{border-collapse:collapse;width:100%} td,th{border:1px solid #333;padding:.3rem .5rem;text-align:left;font-size:.85rem}
.tag{padding:.1rem .4rem;border-radius:3px;background:#433} .hi{background:#633}
.warn{color:#fa0;font-size:.85rem}
#term{background:#000;border:1px solid #333;border-radius:6px;padding:.6rem;height:340px;overflow-y:auto;font-size:.78rem;line-height:1.35}
#term .fetch{color:#8c8} #term .org{color:#7cf;font-weight:bold} #term .done{color:#aaa}
#term .hit,#term .chain{color:#fff;background:#c22;padding:0 .25rem;border-radius:2px;animation:flash 1.2s ease-out}
#term .start{color:#fd0} @keyframes flash{0%{background:#f00;box-shadow:0 0 12px #f00}100%{background:#c22}}
</style></head><body>
<h1>Werkbank-Scanner</h1>
<p class="warn">Regelwerk: sinks.txt (10 Kategorien) &middot; 2 rps &middot; SHA256+Last-Modified-Logging &middot;
Nur read-only GETs &middot; <b>Prior-Art-Check Pflicht vor jedem Report</b> &middot; Live-Beweis vor Einreichung.</p>
<div class="card"><b>LIVE-TERMINAL</b> <span id="termstate"></span>
<div id="term"></div></div>
<div class="card"><b>0) Auto-Scan: alle Orgs, niedrige Rate (1 rps), Werkbank-Muster + KI-Ketten</b>
<p><button onclick="autoStart()">Auto-Scan starten</button>
<button onclick="autoStatus()">Status</button>
<button onclick="autoResults()">Ergebnisse (nur Treffer)</button></p>
<div id="auto"></div></div>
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
let lastEv=0, termLines=0;
async function termPoll(){
  try{
    const r=await fetch('/api/events?since='+lastEv); const j=await r.json(); lastEv=j.last;
    const t=document.getElementById('term');
    for(const e of j.events){
      const d=document.createElement('div'); d.className='line '+e.kind;
      d.textContent=e.ts+'  '+e.msg; t.appendChild(d); termLines++;
      if(e.kind==='hit'||e.kind==='chain'){const st=document.getElementById('termstate'); st.textContent='⚡ TREFFER'; st.style.color='#f33'; setTimeout(()=>{st.textContent='';},1500);}
    }
    while(termLines>350){t.removeChild(t.firstChild);termLines--;}
    t.scrollTop=t.scrollHeight;
  }catch(e){}
  setTimeout(termPoll,1500);
}
termPoll();
let lastBadge = "";
setInterval(async()=>{const r=await fetch('/api/autoscan/status');const j=await r.json();const txt=j.running?('läuft: '+j.done+'/'+j.total):('fertig: '+j.done+'/'+j.total);if(txt!==lastBadge){lastBadge=txt;document.getElementById('termstate').textContent=txt;}},4000);
async function autoStart(){const r=await fetch('/api/autoscan/start');document.getElementById('auto').textContent=await r.text();poll()}
async function autoStatus(){const r=await fetch('/api/autoscan/status');const j=await r.json();document.getElementById('auto').innerHTML='<pre>'+j.done+'/'+j.total+' Orgs'+(j.running?' (läuft)':' (fertig)')+'</pre><pre style="font-size:.7rem;max-height:300px;overflow:auto">'+j.progress.map(p=>p.org+': '+p.bundles+' Bundles, '+p.findings+' Senken, '+p.chains+' Ketten'+(p.chains?' <<<':'')).join('\\n')+'</pre>';if(j.running)setTimeout(poll,5000)}
async function autoResults(){const r=await fetch('/api/autoscan/results');const j=await r.json();document.getElementById('auto').innerHTML='<p>'+j.orgs_mit_treffern+' Org(s) mit Treffern</p><pre style="font-size:.7rem">'+JSON.stringify(j.hits,null,1)+'</pre>'}
function poll(){setTimeout(autoStatus,5000)}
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
        elif self.path.startswith("/api/retriage"):
            import glob
            out = []
            for case in sorted(glob.glob(os.path.join(CASES, "auto-*"))):
                findings, chains = [], []
                for b in glob.glob(os.path.join(case, "bundle-*.js")):
                    body = open(b, "rb").read()
                    findings.extend(scan_bytes(b, body))
                    chains.extend(chain_analysis(body.decode("utf-8", errors="replace")))
                with open(os.path.join(case, "scan.json"), "w", encoding="utf-8") as f:
                    json.dump({"org": os.path.basename(case)[5:], "bundles": len(glob.glob(os.path.join(case, "bundle-*.js"))), "findings": findings, "chains": chains}, f, ensure_ascii=False, indent=1)
                if chains or findings:
                    out.append({"org": os.path.basename(case)[5:], "findings": len(findings), "chains": len(chains)})
            event(f"RE-TRIAGE fertig: {len(out)} Programme mit Treffern (gescharte Heuristik v2)", "hit")
            self._send(200, json.dumps({"programme_mit_treffern": len(out), "treffer": out}).encode())
        elif self.path.startswith("/api/events"):
            since = 0
            if "since=" in self.path:
                try:
                    since = int(self.path.split("since=")[1].split("&")[0])
                except ValueError:
                    pass
            with EV_LOCK:
                evs = [e for e in EVENTS if e["id"] > since][-120:]
            self._send(200, json.dumps({"last": EV_ID[0], "events": evs}).encode())
        elif self.path.startswith("/api/autoscan/start"):
            if AUTOSTATE["running"]:
                self._send(200, json.dumps({"status": "läuft bereits", **{k: AUTOSTATE[k] for k in ("done", "total")}}).encode())
                return
            import threading
            threading.Thread(target=auto_scan_loop, daemon=True).start()
            self._send(200, b'{"status":"gestartet"}')
        elif self.path.startswith("/api/autoscan/status"):
            self._send(200, json.dumps(AUTOSTATE).encode())
        elif self.path.startswith("/api/autoscan/results"):
            hits = []
            base = CASES
            if os.path.isdir(base):
                for d in sorted(os.listdir(base)):
                    p = os.path.join(base, d, "scan.json")
                    if os.path.exists(p):
                        try:
                            r = json.load(open(p))
                            if r.get("chains") or r.get("findings"):
                                hits.append({"slug": d, "org": r.get("org"), "findings": len(r.get("findings", [])), "chains": r.get("chains", [])[:5]})
                        except Exception:
                            pass
            self._send(200, json.dumps({"orgs_mit_treffern": len(hits), "hits": hits}).encode())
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
    srv = None
    for try_port in range(PORT, PORT + 12):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", try_port), Handler)
            srv.daemon_threads = True
            PORT = try_port
            break
        except OSError:
            continue
    if srv is None:
        raise SystemExit(f"kein freier Port in {PORT}..{PORT + 11}")
    print(f"Werkbank-Scanner auf http://127.0.0.1:{PORT} (loopback-only, Regelwerk: {WERKBANK})", flush=True)
    srv.serve_forever()
