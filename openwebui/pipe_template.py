"""
title: zdscan Security Auditor
author: Secure-Scripting-Project team
version: 1.0.0
license: MIT
description: Offline vulnerability scanner for pasted code and scripts. Local Ollama model + RAG knowledge base (CWE/OWASP/CVE patterns) + deterministic rules. No internet, no external APIs.
"""
# Open WebUI "Pipe" Function. Import it in Admin Panel -> Functions -> Import.
#
# This template runs directly from the repository (it imports ../zdscan and reads ../rag).
# tools/build_owui.py turns it into the single self-contained file openwebui/zdscan_openwebui.py
# by filling _MODULES (engine source code, as readable strings) and _KB_GZ_B64 (the RAG
# knowledge base, gzip+base64). Only the Python standard library and pydantic (which Open
# WebUI already ships) are used. The only network destination is the configured Ollama URL.

import asyncio
import base64
import gzip
import json
import os
import re
import sys
import time
import types
from typing import Optional

from pydantic import BaseModel, Field

_MODULES = None          # filled by tools/build_owui.py: {"schema": "<source>", ...}
_MODULE_ORDER = ["schema", "rag", "splitter", "baseline", "llm", "auditor", "agent", "report", "pipeline"]
_KB_GZ_B64 = None        # filled by tools/build_owui.py
_PKG = "zdscan_owui"

LANG_ALIAS = {
    "py": "python", "python3": "python", "python": "python",
    "sh": "shell", "bash": "shell", "zsh": "shell", "shell": "shell", "ksh": "shell", "console": "shell",
    "ps1": "powershell", "powershell": "powershell", "pwsh": "powershell", "ps": "powershell",
    "bat": "batch", "cmd": "batch", "batch": "batch", "dos": "batch",
    "js": "javascript", "javascript": "javascript", "node": "javascript", "ts": "javascript",
    "typescript": "javascript", "jsx": "javascript", "tsx": "javascript",
    "c": "c", "h": "c", "cpp": "cpp", "c++": "cpp", "cc": "cpp", "cs": "csharp", "csharp": "csharp",
    "java": "java", "kotlin": "kotlin", "kt": "kotlin", "go": "go", "golang": "go", "rust": "rust", "rs": "rust",
    "php": "php", "rb": "ruby", "ruby": "ruby", "pl": "perl", "perl": "perl", "lua": "lua",
    "swift": "swift", "scala": "scala", "sql": "sql",
}
LANG_EXT = {"python": ".py", "shell": ".sh", "powershell": ".ps1", "batch": ".bat", "javascript": ".js",
            "c": ".c", "cpp": ".cpp", "csharp": ".cs", "java": ".java", "kotlin": ".kt", "go": ".go",
            "rust": ".rs", "php": ".php", "ruby": ".rb", "perl": ".pl", "lua": ".lua", "swift": ".swift",
            "scala": ".scala", "sql": ".sql"}
_FENCE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[ \t]*([^\n`]*)\n(.*?)^[ \t]*\1[ \t]*$")
_HELP = ("**zdscan Security Auditor** - paste the code or script you want reviewed.\n\n"
         "- Put each file in its own fenced block and name the language, e.g. ```` ```python ```` "
         "or ```` ```bash ````. A file name also works: ```` ```app.py ````.\n"
         "- Unfenced code is analysed as a single file (language is guessed).\n"
         "- Everything runs locally: Ollama model + built-in knowledge base + deterministic rules.")


# ----------------------------------------------------------------------------- engine loading
def _engine():
    """Return the zdscan package: embedded copy (built file) or the repository (template)."""
    if _PKG in sys.modules:
        return sys.modules[_PKG]
    if _MODULES is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        import zdscan.pipeline  # noqa: F401
        pkg = sys.modules["zdscan"]
        sys.modules[_PKG] = pkg
        return pkg
    pkg = types.ModuleType(_PKG)
    pkg.__path__ = []
    sys.modules[_PKG] = pkg
    try:
        for name in _MODULE_ORDER:
            mod = types.ModuleType(f"{_PKG}.{name}")
            mod.__package__ = _PKG
            mod.__file__ = f"<zdscan/{name}.py>"
            sys.modules[mod.__name__] = mod
            exec(compile(_MODULES[name], mod.__file__, "exec"), mod.__dict__)
            setattr(pkg, name, mod)
    except Exception:
        for k in [k for k in sys.modules if k == _PKG or k.startswith(_PKG + ".")]:
            sys.modules.pop(k, None)
        raise
    return pkg


def _kb_docs():
    if _KB_GZ_B64 is not None:
        raw = gzip.decompress(base64.b64decode(_KB_GZ_B64)).decode("utf-8")
        return [json.loads(l) for l in raw.splitlines() if l.strip()]
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rag")
    docs = []
    for n in ("patterns.jsonl", "catalogs.jsonl", "seed_kb.jsonl", "cve_seed.jsonl", "kb.jsonl"):
        p = os.path.join(root, n)
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                docs += [json.loads(l) for l in f if l.strip()]
    return docs


def _default_ollama():
    # 1. The Ollama connection configured in Open WebUI itself (Admin Panel -> Settings -> Connections).
    try:
        from open_webui.config import OLLAMA_BASE_URLS
        urls = getattr(OLLAMA_BASE_URLS, "value", OLLAMA_BASE_URLS)
        for u in urls if isinstance(urls, list) else [urls]:
            if str(u).startswith("http"):
                return str(u).rstrip("/")
    except Exception:  # noqa: BLE001  (not running inside Open WebUI, or another version)
        pass
    # 2. Environment. The official image sets OLLAMA_BASE_URL=/ollama, a placeholder that Open WebUI
    #    resolves itself, so only full URLs are used here.
    for var in ("OLLAMA_BASE_URLS", "OLLAMA_BASE_URL"):
        v = (os.environ.get(var) or "").split(";")[0].strip().rstrip("/")
        if v.startswith("http"):
            return v
    if (os.environ.get("USE_OLLAMA_DOCKER") or "").lower() == "true":
        return "http://localhost:11434"
    return "http://host.docker.internal:11434"


# ----------------------------------------------------------------------------- input parsing
def _message_text(msg):
    c = msg.get("content", "")
    if isinstance(c, list):
        return "\n".join(p.get("text", "") for p in c if isinstance(p, dict) and p.get("type") == "text")
    return c or ""


def _lang_from_info(info):
    info = info.strip().split()[0] if info.strip() else ""
    info = re.sub(r"^\{?\.?|\}$", "", info).lower()
    name = None
    if "." in info and not info.startswith("."):
        name = info
        info = info.rsplit(".", 1)[1]
    elif ":" in info:                                    # ```python:app.py
        info, name = info.split(":", 1)
    return LANG_ALIAS.get(info), name


def extract_sources(text, files=None):
    """-> [(display_name, lang or None, source)] from fenced blocks, attached files, or raw text."""
    out = []
    for i, m in enumerate(_FENCE.finditer(text or ""), 1):
        code = m.group(3)
        if not code.strip():
            continue
        lang, name = _lang_from_info(m.group(2))
        if lang is None and m.group(2).strip().lower() in ("text", "txt", "plain", ""):
            lang = None
        name = name or f"snippet_{i}{LANG_EXT.get(lang, '')}"
        out.append((name, lang, code))
    for f in files or []:
        try:
            meta = f.get("file", f) if isinstance(f, dict) else {}
            content = (meta.get("data") or {}).get("content") or f.get("content")
            fname = meta.get("filename") or meta.get("name") or f.get("name") or "upload.txt"
        except AttributeError:
            continue
        if content and content.strip():
            out.append((os.path.basename(fname), None, content))
    if not out and text and text.strip():
        out.append(("pasted_code", None, text))
    return out


def _is_task_prompt(text):
    return bool(re.match(r"\s*###\s*Task:", text or "")) or "<chat_history>" in (text or "")


# ----------------------------------------------------------------------------- the pipe
class Pipe:
    class Valves(BaseModel):
        OLLAMA_URL: str = Field(default_factory=_default_ollama,
                                description="Ollama URL as seen from the Open WebUI container "
                                            "(default: Open WebUI's own OLLAMA_BASE_URL).")
        MODEL: str = Field(default="qwen2.5-coder:7b",
                           description="Ollama model tag. Keep the 7B for real scans; "
                                       "qwen2.5-coder:3b is faster but misses zero-day logic bugs.")
        USE_RAG: bool = Field(default=True, description="Add retrieved CWE/OWASP/CVE knowledge to each prompt.")
        AGENT_MODE: str = Field(default="full",
                                description="full: profile -> retrieve -> audit -> critic -> fix; "
                                            "fast: one audit call per unit (quicker on slow CPUs).")
        CPU_ONLY: bool = Field(default=False, description="Force num_gpu=0 (to measure CPU-only speed).")
        MAX_LLM_UNITS: int = Field(default=40, description="Max code units sent to the LLM per request; "
                                                          "the rest still get the deterministic rules.")
        TIME_LIMIT_SECONDS: int = Field(default=1800, description="After this, remaining units get rules only.")

    _store = None

    def __init__(self):
        self.valves = self.Valves()

    def _rag(self, eng):
        if not self.valves.USE_RAG:
            return None
        if Pipe._store is None:
            Pipe._store = eng.rag.RagStore(_kb_docs())
        return Pipe._store

    async def pipe(self, body: dict, __user__: Optional[dict] = None, __event_emitter__=None,
                   __task__=None, __files__=None):
        async def status(msg, done=False):
            if __event_emitter__:
                await __event_emitter__({"type": "status", "data": {"description": msg, "done": done}})

        messages = body.get("messages") or []
        text = _message_text(messages[-1]) if messages else ""
        # Open WebUI also calls the selected model for chat titles / tags / follow-ups.
        if __task__ or _is_task_prompt(text):
            task = str(__task__ or "")
            if "tag" in task:
                return json.dumps({"tags": ["Security"]})
            if "follow" in task:
                return json.dumps({"follow_ups": []})
            if "title" in task or _is_task_prompt(text):
                return json.dumps({"title": "Security review"}) if "json" in text.lower() else "Security review"
            return ""

        sources = extract_sources(text, __files__ or body.get("files"))
        if not sources:
            return _HELP

        eng = _engine()
        t0 = time.time()
        cands = []
        for name, lang, src in sources:
            cands += eng.splitter.split_text(src, name=name, lang=lang)
        cands.sort(key=lambda c: -c.score)
        if not cands:
            return _HELP

        v = self.valves
        await status(f"Loading knowledge base and checking Ollama at {v.OLLAMA_URL} ...")
        store = await asyncio.to_thread(self._rag, eng)
        client = eng.pipeline.make_client(v.MODEL, host=v.OLLAMA_URL, cpu_only=v.CPU_ONLY)
        llm_note = ""
        try:
            names = await asyncio.to_thread(client.models)
            if v.MODEL not in names and f"{v.MODEL}:latest" not in names:
                llm_note = (f"model `{v.MODEL}` is not installed in Ollama (run `ollama pull {v.MODEL}` "
                            f"or change the MODEL valve)")
        except Exception as e:  # noqa: BLE001
            llm_note = f"cannot reach Ollama at {v.OLLAMA_URL} ({e}); check the OLLAMA_URL valve"

        mode = v.AGENT_MODE if v.AGENT_MODE in eng.pipeline.AGENT_MODES else "full"
        findings, warnings, step_time = [], [], {}
        llm_units = errors = consec = dropped = bad_json = 0
        for i, cand in enumerate(cands, 1):
            use_llm = (not llm_note and llm_units < v.MAX_LLM_UNITS
                       and time.time() - t0 < v.TIME_LIMIT_SECONDS)
            where = f"{os.path.basename(cand.file)}:{cand.label}"
            await status(f"[{i}/{len(cands)}] {'Analyzing' if use_llm else 'Rule check'} {where} ...")
            fs, info = await asyncio.to_thread(eng.pipeline.analyze_candidate, cand, client, store,
                                               v.MODEL, use_llm, mode)
            findings += fs
            warnings += info["warnings"]
            for k, sec in info["steps"].items():
                step_time[k] = round(step_time.get(k, 0) + sec, 1)
            if use_llm:
                if info["error"]:
                    errors += 1
                    consec += 1
                    if consec >= 3:
                        llm_note = f"the LLM failed 3 times in a row (last error: {info['error'][:200]})"
                else:
                    consec = 0
                    llm_units += 1
                    dropped += info["dropped"]
                    bad_json += info["bad_json"]

        if llm_note:
            llm_note += "; affected units were checked with deterministic rules only"
        findings = eng.pipeline.dedupe(findings)
        meta = dict(model=v.MODEL, agent=mode, scanned=len(cands), total=len(cands), llm_units=llm_units,
                    errors=errors, dropped=dropped, bad_json=bad_json, step_seconds=step_time,
                    rag=f"{store.N} records" if store else "off", llm_note=llm_note, warnings=warnings,
                    seconds=round(time.time() - t0, 1), lang_of={c.file: c.lang for c in cands})
        if llm_units < len(cands) and not llm_note:
            meta["llm_note"] = (f"only {llm_units} of {len(cands)} units were sent to the LLM "
                                f"(MAX_LLM_UNITS / TIME_LIMIT_SECONDS); the rest were checked with rules")
        await status(f"Done: {len(findings)} finding(s) in {meta['seconds']} s", done=True)
        return eng.report.render_markdown(findings, meta, title="zdscan security review")
