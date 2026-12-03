"""JSON and Markdown report writers.

Model output is untrusted text: before it goes into Markdown (which Open WebUI renders) we
neutralize raw HTML and image links, and put code in fences longer than any backtick run.
"""
import json
import os
import re

_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_DETECTOR = {"llm": "LLM", "static": "deterministic rule", "llm+static": "LLM + deterministic rule"}


def sort_findings(findings):
    return sorted(findings, key=lambda f: (_SEV.get(f.severity, 4), -f.confidence, f.file, f.line))


def write_json(findings, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump([x.to_dict() for x in sort_findings(findings)], f, ensure_ascii=False, indent=2)


def safe_text(s):
    """Plain text from the model -> inert Markdown (no HTML, no remote images)."""
    s = (s or "").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"!\[", r"!\\[", s)


def fence(code, lang=""):
    ticks = "`" * max(3, max((len(m) for m in re.findall(r"`+", code or "")), default=0) + 1)
    return f"{ticks}{lang}\n{code}\n{ticks}"


def _finding_block(i, f, lang):
    L = [f"## {i}. [{f.severity.upper()}] {f.cwe}: {safe_text(f.title)}",
         f"`{os.path.basename(f.file)}:{f.line}` in `{f.function}` | confidence {f.confidence:.2f} | "
         f"detected by: {_DETECTOR.get(f.detector, f.detector)}",
         "", fence(f.evidence, lang), ""]
    if f.disputed:
        L += [f"**Critic:** {safe_text(f.disputed)}", ""]
    L += [f"**Attack path:** {safe_text(f.attacker_path)}", "",
          f"**Why it is exploitable:** {safe_text(f.explanation)}", ""]
    if f.fix:
        L += ["**Suggested fix:**", "", fence(f.fix, lang), ""]
    return L


def render_markdown(findings, meta, title="zdscan security report"):
    all_fs = sort_findings(findings)
    fs = [f for f in all_fs if not f.disputed]
    disputed = [f for f in all_fs if f.disputed]
    counts = {s: sum(1 for f in all_fs if f.severity == s) for s in _SEV}
    L = [f"# {title}", "",
         f"- **Findings:** {len(all_fs)} (critical {counts['critical']}, high {counts['high']}, "
         f"medium {counts['medium']}, low {counts['low']})"
         + (f", of which {len(disputed)} disputed by the critic (listed at the end)" if disputed else ""),
         f"- **Model:** `{meta.get('model')}` (agent: {meta.get('agent', '-')}) | units analyzed: "
         f"{meta.get('scanned')}/{meta.get('total')} (with LLM: {meta.get('llm_units', '-')}) | "
         f"time: {meta.get('seconds')} s | RAG: {meta.get('rag')}",
         f"- Hallucinated findings dropped: {meta.get('dropped')} | invalid JSON answers: {meta.get('bad_json')} "
         f"| LLM errors: {meta.get('errors')}"]
    if meta.get("step_seconds"):
        L.append("- Time per agent step: " + ", ".join(f"{k} {v} s" for k, v in meta["step_seconds"].items()))
    if meta.get("llm_note"):
        L.append(f"- **Note:** {meta['llm_note']}.")
    if meta.get("warnings"):
        L += ["", "> **Warning: the scanned code contains text addressed to an AI reviewer** "
                  "(possible attempt to manipulate this scanner). It was treated as data and ignored:"]
        L += [f"> - `{safe_text(w)}`" for w in meta["warnings"][:10]]
    L.append("")
    if not all_fs:
        L += ["No vulnerabilities were found in the analyzed code.", ""]
    lang_of = meta.get("lang_of", {})
    for i, f in enumerate(fs, 1):
        L += _finding_block(i, f, lang_of.get(f.file, ""))
    if disputed:
        L += ["---", "", "# Disputed by the critic: review manually", "",
              "The critic step pointed to a line that may already prevent these. They are kept because a "
              "missed vulnerability is worse than a false alarm.", ""]
        for i, f in enumerate(disputed, len(fs) + 1):
            L += _finding_block(i, f, lang_of.get(f.file, ""))
    return "\n".join(L)


def write_markdown(findings, meta, path):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(findings, meta))
