"""Auditor prompt'u ve cevap ayristirma (Kisi 1).

Kucuk modellerin tahmin yurutmesini engellemek icin:
  - model koddan BIREBIR bir satir (evidence) gostermek zorunda,
  - saldirgan verisinin o satira nasil ulastigini anlatmak zorunda,
  - evidence kodda bulunamazsa bulgu atilir.
"""
import json
import re
from .schema import Finding, SEVERITIES

SYSTEM = ("You are a security code auditor. You review ONE function at a time and report only "
          "real, exploitable vulnerabilities. Never invent code that is not shown. "
          "If the function is safe, report nothing. Answer with JSON only.")

MAX_CODE_CHARS = 4000


def numbered(cand):
    code = cand.code
    cut = len(code) > MAX_CODE_CHARS
    if cut:
        code = code[:MAX_CODE_CHARS]
    rows = [f"{cand.start + i:5d} | {l}" for i, l in enumerate(code.split("\n"))]
    if cut:
        rows.append("      | ... (truncated)")
    return "\n".join(rows)


def auditor_prompt(cand):
    return (
        f"Language: {cand.lang}\nFile: {cand.file}\n"
        f"Function: {cand.name} (lines {cand.start}-{cand.end})\n\n"
        f"Code (line-numbered):\n{numbered(cand)}\n\n"
        "Rules:\n"
        "1. Report a vulnerability only if untrusted data (arguments, network, files, environment, "
        "user input) can reach a dangerous operation without validation.\n"
        "2. \"evidence\" must be ONE line copied exactly from the code above (without the line number).\n"
        "3. \"attacker_path\" must explain step by step how attacker data reaches that line.\n"
        "4. Code that validates, bound-checks, parameterizes or escapes the data is SAFE: return an empty list.\n"
        "5. Use CWE ids.\n\n"
        "Return JSON exactly in this form:\n"
        "{\"findings\":[{\"line\":<number>,\"evidence\":\"<exact line>\",\"cwe\":\"CWE-<id>\","
        "\"severity\":\"low|medium|high|critical\",\"title\":\"<short>\","
        "\"attacker_path\":\"<how input reaches it>\",\"explanation\":\"<why exploitable>\","
        "\"confidence\":<0.0-1.0>}]}\n"
        "If the function is safe: {\"findings\":[]}")


def _json_obj(text):
    text = re.sub(r"^```(?:json)?|```$", "", (text or "").strip(), flags=re.M).strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    a = text.find("{")
    while a != -1:
        depth = 0
        for i in range(a, len(text)):
            depth += (text[i] == "{") - (text[i] == "}")
            if depth == 0:
                try:
                    return json.loads(text[a:i + 1])
                except ValueError:
                    break
        a = text.find("{", a + 1)
    return None


def _norm(s):
    return re.sub(r"\s+", " ", s or "").strip()


def parse_response(text, cand, model=""):
    """-> (findings, dropped, bad_json)"""
    obj = _json_obj(text)
    if obj is None:
        return [], 0, True
    items = obj if isinstance(obj, list) else obj.get("findings", [obj] if "evidence" in obj else [])
    lines = cand.code.split("\n")
    out, dropped, seen = [], 0, set()
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict):
            continue
        ev = _norm(str(it.get("evidence", "")))
        idx = next((i for i, l in enumerate(lines) if ev and (_norm(l) == ev or ev in _norm(l))), None)
        if idx is None:                       # kodda olmayan satir = uydurma
            dropped += 1
            continue
        m = re.search(r"(\d+)", str(it.get("cwe", "")))
        cwe = f"CWE-{m.group(1)}" if m else "CWE-unknown"
        sev = str(it.get("severity", "medium")).lower()
        try:
            conf = max(0.0, min(1.0, float(it.get("confidence", 0.5))))
        except (TypeError, ValueError):
            conf = 0.5
        line = cand.start + idx
        if (line, cwe) in seen:
            continue
        seen.add((line, cwe))
        out.append(Finding(file=cand.file, function=cand.name, line=line, cwe=cwe,
                           severity=sev if sev in SEVERITIES else "medium",
                           title=str(it.get("title", ""))[:120], evidence=lines[idx].strip(),
                           attacker_path=str(it.get("attacker_path", ""))[:500],
                           explanation=str(it.get("explanation", ""))[:500],
                           confidence=conf, model=model))
    return out, dropped, False
