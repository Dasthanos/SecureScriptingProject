"""FAKE Ollama (no model): only for testing the pipeline offline without a model.
  python tests/mock_ollama.py [port]      then:  python -m zdscan scan tests/samples --host http://127.0.0.1:11435
It is NOT a real model: it invents findings with a few regexes. It also records the last
request in LAST_REQUEST so tests can inspect the prompt."""
import json, re, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

RULES = [(r"\bstrcpy\(", "CWE-120"), (r"\bprintf\(\w+\)", "CWE-134"), (r"os\.system\(", "CWE-78"),
         (r"execute\(f[\"']", "CWE-89"), (r"pickle\.loads", "CWE-502"), (r"memcpy\(dst, src, n\)", "CWE-787"),
         (r"request\.args\[", "CWE-22")]
LAST_REQUEST = {}
STEPS = []          # agent step of every request, in order (PROFILE, AUDIT, CRITIC, FIX)


def code_of(prompt):
    m = re.search(r"<<<CODE-(\w+)\n(.*?)\nCODE-\1>>>", prompt, re.S)
    return m.group(2) if m else ""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, o):
        b = json.dumps(o).encode(); self.send_response(200)
        self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        self._send({"models": [{"name": "mock:latest"}]} if "tags" in self.path else {"models": []})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        LAST_REQUEST.clear(); LAST_REQUEST.update(body)
        prompt = body["messages"][-1]["content"]
        STEPS.append(re.search(r"\nSTEP: (\w+)", prompt).group(1) if "\nSTEP: " in prompt else "OTHER")
        if "\nSTEP: PROFILE" in prompt:
            return self._reply({"purpose": "mock", "attacker_inputs": ["function arguments"],
                                "sensitive_operations": ["mock"], "existing_checks": [], "suspicions": []})
        if "\nSTEP: CRITIC" in prompt:
            n = len(re.findall(r"^\[\d+\] line", prompt, re.M))
            return self._reply({"verdicts": [{"id": i, "verdict": "real", "guard_line": "", "reason": "mock"}
                                             for i in range(1, n + 1)]})
        if "\nSTEP: FIX" in prompt:
            return self._reply({"fix": "mock corrected code line", "note": "mock"})
        out = []
        lines = code_of(prompt).split("\n")
        # read_packet_safe has a bound check two lines above: a real model should see it
        guarded = any("sizeof dst" in l for l in lines)
        for row in lines:
            m = re.match(r"\s*(\d+) \| (.*)", row)
            for rx, cwe in RULES:
                if m and re.search(rx, m.group(2)) and not (cwe == "CWE-787" and guarded):
                    out.append({"line": int(m.group(1)), "evidence": m.group(2).strip(), "cwe": cwe,
                                "severity": "high", "title": "mock", "attacker_path": "mock path",
                                "explanation": "mock", "fix": "mock fix", "confidence": 0.6})
        self._reply({"findings": out})

    def _reply(self, obj):
        self._send({"message": {"content": json.dumps(obj)}, "eval_count": 10, "eval_duration": 10**9,
                    "prompt_eval_count": 100, "prompt_eval_duration": 10**9, "total_duration": 2 * 10**9})


def serve(port=11435):
    HTTPServer(("127.0.0.1", port), H).serve_forever()


if __name__ == "__main__":
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 11435)
