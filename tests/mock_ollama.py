"""SAHTE Ollama (model yok): sadece boru hattini internetsiz/modelsiz denemek icin.
  python3 tests/mock_ollama.py &      sonra:  python3 -m zdscan scan tests/samples --host http://127.0.0.1:11435
Gercek model degildir; basit regex ile bulgu uydurur."""
import json, re, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

RULES = [(r"\bstrcpy\(", "CWE-120"), (r"\bprintf\(\w+\)", "CWE-134"), (r"os\.system\(", "CWE-78"),
         (r"execute\(f[\"']", "CWE-89"), (r"pickle\.loads", "CWE-502")]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, o):
        b = json.dumps(o).encode(); self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        self._send({"models": [{"name": "mock:latest"}]} if "tags" in self.path else {"models": []})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        prompt = body["messages"][-1]["content"]
        code = prompt.split("Code (line-numbered):")[-1].split("Rules:")[0]
        out = []
        for row in code.split("\n"):
            m = re.match(r"\s*(\d+) \| (.*)", row)
            for rx, cwe in RULES:
                if m and re.search(rx, m.group(2)):
                    out.append({"line": int(m.group(1)), "evidence": m.group(2).strip(), "cwe": cwe,
                                "severity": "high", "title": "mock", "attacker_path": "mock path",
                                "explanation": "mock", "confidence": 0.6})
        self._send({"message": {"content": json.dumps({"findings": out})}, "eval_count": 10, "eval_duration": 10**9})


HTTPServer(("127.0.0.1", 11435), H).serve_forever()
