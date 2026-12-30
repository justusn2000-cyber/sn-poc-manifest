# Werkbank-Scanner

Lokaler Bundle-Scanner (loopback-only) mit Werkbank-Regelwerk: 10 Sink-Kategorien,
2 rps, SHA256+Last-Modified-Logging, Intigriti-API-Programmliste, BugEx-Programme.

## Ein Befehl (ohne Installation)
```bash
curl -fsSL https://raw.githubusercontent.com/justusn2000-cyber/sn-poc-manifest/main/server.py | PORT=8780 WERKBANK="$HOME/.werkbank" INTIGRITI_KEY="<dein-key>" python3 -
```

## Dauerhaft
```bash
git clone https://github.com/justusn2000-cyber/sn-poc-manifest && cd sn-poc-manifest
WERKBANK="$PWD/werkbank" PORT=8780 python3 server.py
```
→ http://127.0.0.1:8780

Key nie committen: nur per env (INTIGRITI_KEY) oder werkbank/.intigriti.key (chmod 600, gitignored).
