"""Local Ollama client (Kisi 1). Standard library only; never talks to anything but the Ollama host."""
import json
import os
import urllib.request
import urllib.error

DEFAULT_MODEL = "qwen2.5-coder:7b"
FAST_MODEL = "qwen2.5-coder:3b"


class LLMError(Exception):
    pass


def default_host():
    h = os.environ.get("OLLAMA_HOST") or os.environ.get("OLLAMA_BASE_URL") or "http://127.0.0.1:11434"
    h = h.split(";")[0].strip()
    if h.startswith("0.0.0.0"):
        h = h.replace("0.0.0.0", "127.0.0.1", 1)
    if "://" not in h:
        h = "http://" + h
    h = h.rstrip("/")
    if h.count(":") == 1:                      # scheme only, no port -> Ollama default port
        h += ":11434"
    return h


class Ollama:
    def __init__(self, model, host=None, num_ctx=8192, num_predict=1200, timeout=900,
                 temperature=0.0, cpu_only=False, schema=None):
        self.model, self.host = model, (host or default_host()).rstrip("/")
        self.num_ctx, self.num_predict = num_ctx, num_predict
        self.timeout, self.temperature = timeout, temperature
        self.cpu_only = cpu_only
        self.schema = schema            # JSON schema (Ollama >= 0.5); falls back to "json" if rejected

    def _req(self, path, payload=None, timeout=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.host + path, data=data,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", "ignore")[:300]
            except Exception:
                pass
            err = LLMError(f"{self.host}{path}: HTTP {e.code} {body}")
            err.code = e.code
            raise err from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise LLMError(f"{self.host}{path}: {e}") from e

    def models(self):
        return [m.get("name", "") for m in self._req("/api/tags", timeout=10).get("models", [])]

    def running(self):
        return self._req("/api/ps", timeout=10).get("models", [])

    def chat(self, system, prompt, num_predict=None, fmt=None):
        """-> (text, stats). Output is forced to JSON: the given schema (fmt) or the client's
        default schema if the server supports structured outputs, else format=json."""
        options = {"temperature": self.temperature, "num_ctx": self.num_ctx,
                   "num_predict": num_predict or self.num_predict}
        if self.cpu_only:
            options["num_gpu"] = 0
        schema = (fmt or self.schema) if self.schema is not None else None
        payload = {"model": self.model, "stream": False, "format": schema or "json",
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": prompt}],
                   "options": options}
        try:
            j = self._req("/api/chat", payload)
        except LLMError as e:
            if self.schema and getattr(e, "code", None) in (400, 500):
                self.schema = None                    # old Ollama: no structured outputs
                payload["format"] = "json"
                j = self._req("/api/chat", payload)
            else:
                raise
        text = (j.get("message") or {}).get("content", "")
        ec, ed = j.get("eval_count", 0), j.get("eval_duration", 0)
        pc, pd = j.get("prompt_eval_count", 0), j.get("prompt_eval_duration", 0)
        # prompt_eval_count only counts tokens that were NOT served from Ollama's prefix cache
        return text, {"tokens": ec, "tok_per_s": round(ec / (ed / 1e9), 1) if ed else 0.0,
                      "prompt_tokens": pc, "prompt_tok_per_s": round(pc / (pd / 1e9), 1) if pd else 0.0,
                      "seconds": round(j.get("total_duration", 0) / 1e9, 1)}
