"""Agent steps around the audit call.

    1. PROFILE  short JSON description of the unit: purpose, attacker inputs, sensitive operations,
                existing checks, suspicions. Used as the retrieval query (it matches the wording of
                the mistake-shape cards far better than raw identifiers) and shown to the auditor.
    2. RETRIEVE rag.context_for(..., profile=...)
    3. AUDIT    auditor.auditor_prompt (checklist, evidence line, fix)
    4. CRITIC   tries to refute each LLM finding. It never deletes one: if it quotes a guard line that
                really exists in the code, the finding is marked "disputed" (lower confidence, listed
                separately for manual review). Deterministic findings never go through the critic.
    5. FIX      asks for a concrete fix only when the audit left the fix empty or vague.

All prompts start with the same system message and auditor.unit_prefix(cand, nonce), so Ollama
can reuse the KV cache for the code part; each extra step mostly costs its output tokens.
"""
import json
import re

from .auditor import SYSTEM, unit_prefix, _json_obj, _norm

PROFILE_SCHEMA = {
    "type": "object",
    "properties": {
        "purpose": {"type": "string"},
        "attacker_inputs": {"type": "array", "items": {"type": "string"}},
        "sensitive_operations": {"type": "array", "items": {"type": "string"}},
        "existing_checks": {"type": "array", "items": {"type": "string"}},
        "suspicions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["purpose", "attacker_inputs", "sensitive_operations", "existing_checks", "suspicions"],
}

CRITIC_SCHEMA = {
    "type": "object",
    "properties": {"verdicts": {"type": "array", "items": {
        "type": "object",
        "properties": {"id": {"type": "integer"},
                       "verdict": {"type": "string", "enum": ["real", "false_positive"]},
                       "guard_line": {"type": "string"},
                       "reason": {"type": "string"}},
        "required": ["id", "verdict", "guard_line", "reason"]}}},
    "required": ["verdicts"],
}

FIX_SCHEMA = {
    "type": "object",
    "properties": {"fix": {"type": "string"}, "note": {"type": "string"}},
    "required": ["fix", "note"],
}

NUM_PREDICT = {"profile": 260, "critic": 320, "fix": 420}


# ------------------------------------------------------------------ prompts
def profile_prompt(cand, nonce):
    return (unit_prefix(cand, nonce) +
            "\nSTEP: PROFILE\n"
            "Do not look for bugs yet. Describe the code above for a security reviewer, briefly:\n"
            "- purpose: one sentence.\n"
            "- attacker_inputs: every value an outsider could influence (parameter, request field, file, "
            "env var, argument, network data, DB row written by users) and where it comes from.\n"
            "- sensitive_operations: what the code does that matters for security (runs commands, builds "
            "queries/paths/URLs/HTML, reads/writes/deletes files, changes money/roles/state, allocates or "
            "copies memory, checks credentials, signs/verifies, redirects).\n"
            "- existing_checks: validations, bound checks, escaping, ownership/role checks, locks that exist.\n"
            "- suspicions: assumptions the code makes that an attacker might break (up to 4 short items).\n"
            'Return JSON: {"purpose":"...","attacker_inputs":[...],"sensitive_operations":[...],'
            '"existing_checks":[...],"suspicions":[...]}')


def critic_prompt(cand, nonce, findings):
    items = []
    for i, f in enumerate(findings, 1):
        items.append(f"[{i}] line {f.line} {f.cwe}: {f.title}\n    evidence: {f.evidence}\n"
                     f"    attack path: {f.attacker_path[:300]}")
    return (unit_prefix(cand, nonce) +
            "\nSTEP: CRITIC\n"
            "A first review reported the possible vulnerabilities below in the fenced code. Act as a skeptical "
            "second reviewer and try to REFUTE each one.\n"
            "Mark a finding false_positive ONLY if (a) a specific line in the code prevents the attack "
            "(validation, bound check, escaping, parameterization, ownership or role check, lock), or (b) the "
            "data clearly cannot be influenced by an attacker. In case (a) copy that guarding line exactly into "
            "guard_line. The reported line may itself be the check that blocks the attack (for example it compares "
            "the owner with the current user or validates a bound): then it is false_positive and guard_line is "
            "that line. If you are unsure, the verdict is real.\n\n" + "\n".join(items) + "\n\n"
            'Return JSON: {"verdicts":[{"id":1,"verdict":"real|false_positive","guard_line":"<exact line or empty>",'
            '"reason":"<short>"}]}')


def fix_prompt(cand, nonce, f):
    return (unit_prefix(cand, nonce) +
            "\nSTEP: FIX\n"
            f"Vulnerability at line {f.line} ({f.cwe}): {f.title}\nEvidence: {f.evidence}\n"
            f"Why: {f.explanation[:300]}\n"
            "Write the corrected code for the affected line(s) in the same language. Keep the behavior for "
            "legitimate input, prefer safe library APIs, allow-lists and parameterization over filtering.\n"
            'Return JSON: {"fix":"<corrected code>","note":"<one sentence>"}')


# ------------------------------------------------------------------ steps
def _chat(client, prompt, schema, step):
    text, st = client.chat(SYSTEM, prompt, num_predict=NUM_PREDICT[step], fmt=schema)
    return _json_obj(text), st


def profile(client, cand, nonce):
    """-> (profile dict or None, stats). Raises LLMError if Ollama fails."""
    obj, st = _chat(client, profile_prompt(cand, nonce), PROFILE_SCHEMA, "profile")
    if not isinstance(obj, dict):
        return None, st
    return {k: obj.get(k) for k in PROFILE_SCHEMA["properties"] if obj.get(k)}, st


def profile_text(p):
    if not p:
        return ""
    out = []
    for k, label in (("purpose", "Purpose"), ("attacker_inputs", "Attacker inputs"),
                     ("sensitive_operations", "Sensitive operations"), ("existing_checks", "Existing checks"),
                     ("suspicions", "Suspicions")):
        v = p.get(k)
        if isinstance(v, list):
            v = "; ".join(str(x) for x in v[:8])
        if v:
            out.append(f"- {label}: {str(v)[:400]}")
    return "\n".join(out)


def _line_in_code(text, cand):
    t = _norm(re.sub(r"^\d+\s*\|\s*", "", text or ""))
    if len(t) < 4:
        return None
    for i, l in enumerate(cand.code.split("\n")):
        nl = _norm(l)
        if nl and (nl == t or t in nl):
            return cand.start + i
    return None


_CHECK_LINE = re.compile(r"^\s*(\}\s*)?(else\s+if|elif|if|unless|assert|require|guard|when)\b", re.I)


def _guard_ok(guard, f, cand):
    """A quoted guard refutes a finding if it is another line of the code, or if the reported line
    is itself the check (the model flagged the guard instead of a missing one)."""
    if guard is None:
        return False
    if guard != f.line:
        return True
    return bool(_CHECK_LINE.match(cand.code.split("\n")[guard - cand.start]))


def critic(client, cand, nonce, findings):
    """-> (findings, disputed, stats). The critic never deletes a finding: a missed vulnerability
    costs far more than a false alarm. If it quotes a guard line that really exists, the finding is
    marked disputed (lower confidence, shown separately for manual review with the critic's reason)."""
    if not findings:
        return findings, [], {}
    obj, st = _chat(client, critic_prompt(cand, nonce, findings), CRITIC_SCHEMA, "critic")
    verdicts = {}
    for v in (obj or {}).get("verdicts", []) if isinstance(obj, dict) else []:
        try:
            verdicts[int(v.get("id"))] = v
        except (TypeError, ValueError):
            continue
    disputed = []
    for i, f in enumerate(findings, 1):
        v = verdicts.get(i)
        if not v:
            continue
        if str(v.get("verdict")).lower() == "false_positive":
            guard = _line_in_code(v.get("guard_line", ""), cand)
            if _guard_ok(guard, f, cand):
                f.disputed = (f"line {guard} may already prevent this: "
                              f"{str(v.get('reason', '')).strip()[:200]}")
                f.confidence = round(f.confidence * 0.5, 2)
                disputed.append(f)
            else:
                f.confidence = round(f.confidence * 0.7, 2)      # doubted, but no proof
        else:
            f.confidence = round(min(1.0, f.confidence + 0.1), 2)
    return findings, disputed, st


def needs_fix(f):
    return len((f.fix or "").strip()) < 15


def fix(client, cand, nonce, f):
    obj, st = _chat(client, fix_prompt(cand, nonce, f), FIX_SCHEMA, "fix")
    if isinstance(obj, dict) and str(obj.get("fix", "")).strip():
        f.fix = str(obj["fix"]).strip()[:800]
    return st


def dumps_profile(p):
    return json.dumps(p or {}, ensure_ascii=False)
