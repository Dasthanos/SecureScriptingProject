"""Yerel Ollama istemcisi (Kisi 1). Sadece standart kutuphane; localhost disina cikmaz."""
import json
import os
import urllib.request
import urllib.error


class LLMError(Exception):
    pass


def default_host():
    h = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    if "://" not in h:
        h = "http://" + h
    return h.rstrip("/")


class Ollama:
    def __init__(self, model, host=None, num_ctx=4096, num_predict=700, timeout=300, temperature=0.0):
        self.model, self.host = model, (host or default_host()).rstrip("/")
        self.num_ctx, self.num_predict = num_ctx, num_predict
        self.timeout, self.temperature = timeout, temperature

    def _req(self, path, payload=None, timeout=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.host + path, data=data,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise LLMError(f"{self.host}{path}: {e}") from e

    def models(self):
        return [m.get("name", "") for m in self._req("/api/tags", timeout=10).get("models", [])]

    def running(self):
        return self._req("/api/ps", timeout=10).get("models", [])

    def chat(self, system, prompt):
        """-> (metin, istatistik). Cikti JSON olmaya zorlanir (format=json)."""
        j = self._req("/api/chat", {
            "model": self.model, "stream": False, "format": "json",
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": prompt}],
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx,
                        "num_predict": self.num_predict}})
        text = (j.get("message") or {}).get("content", "")
        ec, ed = j.get("eval_count", 0), j.get("eval_duration", 0)
        return text, {"tokens": ec, "tok_per_s": round(ec / (ed / 1e9), 1) if ed else 0.0}
