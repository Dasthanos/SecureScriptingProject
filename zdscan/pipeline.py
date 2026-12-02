"""Main flow: split -> rank -> (RAG) LLM audit + deterministic baseline -> merge -> report.

Guarantees:
  - Partial runs still produce output: findings are appended to out/findings.jsonl as they appear.
  - If the LLM is unavailable or keeps failing, the scan continues with the deterministic
    baseline only (the report says so). A scan never silently returns nothing.
  - analyze_candidate() is the single shared step used by both the CLI and the Open WebUI pipe.
"""
import json
import os
import secrets
import time

from . import agent
from .splitter import split_path
from .llm import Ollama, LLMError
from .auditor import SYSTEM, RESPONSE_SCHEMA, auditor_prompt, parse_response, merge
from .rag import load_default, context_for
from .verifier import verify
from . import baseline
from . import report

MAX_CONSECUTIVE_ERRORS = 3


def make_client(model, host=None, cpu_only=False):
    return Ollama(model, host=host, cpu_only=cpu_only, schema=RESPONSE_SCHEMA)


AGENT_MODES = ("full", "fast")


def analyze_candidate(cand, client, store, model="", use_llm=True, do_verify=False, mode="full"):
    """One unit of code -> (findings, info).

    mode "full": profile -> retrieve -> audit -> critic -> fix (agentic, 2-4 LLM calls per unit)
    mode "fast": retrieve -> audit (1 LLM call per unit)
    Deterministic rules always run and their findings are always kept.
    info: llm_ok, error, dropped, bad_json, refuted, stats, steps {name: seconds}, warnings, profile."""
    info = {"llm_ok": False, "error": None, "dropped": 0, "bad_json": False, "refuted": [], "stats": {},
            "steps": {}, "profile": None, "warnings": baseline.injection_warnings(cand)}
    static = baseline.scan(cand)
    llm_findings = []
    if use_llm and client is not None:
        nonce = secrets.token_hex(4)
        try:
            prof_text = ""
            if mode == "full":
                t = time.time()
                prof, _ = agent.profile(client, cand, nonce)
                info["steps"]["profile"] = round(time.time() - t, 1)
                info["profile"] = prof
                prof_text = agent.profile_text(prof)
            ref = context_for(store, cand.code, lang=cand.lang, tags=cand.tags, profile=prof_text)
            t = time.time()
            text, st = client.chat(SYSTEM, auditor_prompt(cand, reference=ref, nonce=nonce, profile=prof_text))
            info["steps"]["audit"] = round(time.time() - t, 1)
            info["llm_ok"], info["stats"] = True, st
            llm_findings, info["dropped"], info["bad_json"] = parse_response(text, cand, model=model)
            if mode == "full" and llm_findings:
                t = time.time()
                llm_findings, info["refuted"], _ = agent.critic(client, cand, nonce, llm_findings)
                info["steps"]["critic"] = round(time.time() - t, 1)
                todo = [f for f in llm_findings if agent.needs_fix(f)]
                if todo:
                    t = time.time()
                    for f in todo[:3]:
                        agent.fix(client, cand, nonce, f)
                    info["steps"]["fix"] = round(time.time() - t, 1)
        except LLMError as e:
            info["error"] = str(e)
    findings = merge(llm_findings, static)
    if do_verify:
        findings = [verify(f, cand) for f in findings]
    return findings, info


def dedupe(findings):
    """Overlapping windows can report the same line twice: keep the most confident."""
    best = {}
    for f in findings:
        k = (f.file, f.line, f.cwe)
        if k not in best or f.confidence > best[k].confidence:
            best[k] = f
    return list(best.values())


def scan(args, log=print):
    t0 = time.time()
    cands = split_path(args.path)
    log(f"{len(cands)} units (functions / top-level blocks / windows), most risky first")
    if args.dry_run:
        for i, c in enumerate(cands, 1):
            log(f"{i:3d}. score={c.score:5.1f}  {os.path.basename(c.file)}:{c.label} ({c.lang}) "
                f"[{', '.join(c.tags)}]")
        return []

    store = None if args.no_rag else load_default(args.rag_dir)          # load once
    rag_info = f"{store.N} records" if store else "off"
    log(f"RAG: {rag_info}")
    client = None if args.static_only else make_client(args.model, args.host, args.cpu)
    os.makedirs(args.out, exist_ok=True)
    jl = open(os.path.join(args.out, "findings.jsonl"), "w", encoding="utf-8")

    agent_mode = getattr(args, "agent", "full")
    findings, warnings, refuted, step_time = [], [], [], {}
    scanned = llm_units = errors = consec = dropped = bad_json = 0
    llm_disabled_reason = "disabled by --static-only" if args.static_only else ""
    try:
        for cand in cands:
            over_budget = args.budget and llm_units >= args.budget
            over_time = args.time_limit and time.time() - t0 > args.time_limit
            use_llm = client is not None and not llm_disabled_reason and not over_budget and not over_time
            fs, info = analyze_candidate(cand, client, store, model=args.model, use_llm=use_llm,
                                         do_verify=args.verify, mode=agent_mode)
            scanned += 1
            warnings += info["warnings"]
            refuted += [f"{os.path.basename(f.file)}:{f.line} {f.cwe} {f.title}" for f in info["refuted"]]
            for k, v in info["steps"].items():
                step_time[k] = round(step_time.get(k, 0) + v, 1)
            if use_llm:
                if info["error"]:
                    errors += 1
                    consec += 1
                    log(f"LLM error ({consec}/{MAX_CONSECUTIVE_ERRORS}): {info['error']}")
                    if consec >= MAX_CONSECUTIVE_ERRORS:
                        llm_disabled_reason = ("LLM failed repeatedly (is `ollama serve` running?); "
                                               "remaining units were checked with deterministic rules only")
                        log(llm_disabled_reason)
                else:
                    consec = 0
                    llm_units += 1
                    dropped += info["dropped"]
                    bad_json += info["bad_json"]
            for f in fs:
                findings.append(f)
                jl.write(json.dumps(f.to_dict(), ensure_ascii=False) + "\n")
                jl.flush()
            mode = "llm+rules" if info["llm_ok"] else "rules only"
            tps = f", {info['stats'].get('tok_per_s')} tok/s" if info["llm_ok"] else ""
            log(f"[{scanned}/{len(cands)}] {os.path.basename(cand.file)}:{cand.label} -> "
                f"{len(fs)} finding(s) ({mode}{tps})")
    except KeyboardInterrupt:
        log("Ctrl+C: writing results so far")
    finally:
        jl.close()
        findings = dedupe(findings)
        meta = dict(model=args.model if client else "-", agent=agent_mode if client else "-",
                    scanned=scanned, llm_units=llm_units,
                    total=len(cands), errors=errors, dropped=dropped, bad_json=bad_json, rag=rag_info,
                    llm_note=llm_disabled_reason, warnings=warnings, refuted=refuted, step_seconds=step_time,
                    seconds=round(time.time() - t0, 1), lang_of={c.file: c.lang for c in cands})
        report.write_json(findings, os.path.join(args.out, "findings.json"))
        report.write_markdown(findings, meta, os.path.join(args.out, "report.md"))
        with open(os.path.join(args.out, "run.json"), "w") as f:
            json.dump(meta, f, indent=2)
    log(f"done: {len(findings)} finding(s) -> {args.out}/findings.json, report.md")
    return findings


def doctor(args, log=print):
    """Ollama + model + speed check (use --cpu to measure what a CPU-only grader will see)."""
    c = Ollama(args.model, host=args.host, cpu_only=args.cpu, num_predict=60)
    try:
        names = c.models()
    except LLMError as e:
        log(f"Cannot reach Ollama at {c.host}: {e}\n -> start it with `ollama serve`")
        return 1
    log(f"Ollama OK at {c.host}, {len(names)} model(s): {', '.join(names) or '-'}")
    if args.model not in names and f"{args.model}:latest" not in names:
        log(f"WARNING: {args.model} is not installed -> ollama pull {args.model}")
        return 1
    snippet = "void f(char *s){ char buf[16]; strcpy(buf, s); }"
    try:
        c.chat("Reply with JSON only.", f'Is this C code vulnerable? {snippet} Reply {{"vulnerable":true|false}}')
        _, st = c.chat("Reply with JSON only.", f'Name the CWE for: {snippet}. Reply {{"cwe":"CWE-x"}}')
    except LLMError as e:
        log(f"Model did not answer: {e}")
        return 1
    log(f"speed: {st['tok_per_s']} tokens/s generation, {st['prompt_tok_per_s']} tokens/s prompt"
        + (" (CPU only)" if args.cpu else ""))
    for m in c.running():
        size, vram = m.get("size", 0), m.get("size_vram", 0)
        if size:
            log(f"{m.get('name')}: {round(100 * vram / size)}% on GPU ({vram / 1e9:.1f}/{size / 1e9:.1f} GB)")
    return 0
