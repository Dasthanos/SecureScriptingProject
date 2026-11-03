"""Ana akis: bol -> sirala -> (RAG ile) LLM'e sor -> dogrula -> rapor.

Kismi calisma da sonuc verir: bulgular out/findings.jsonl'e anlik yazilir;
--budget / --time-limit ile dolunca ya da 3 ust uste LLM hatasinda temiz sekilde durur.
"""
import json
import os
import time

from .splitter import split_path
from .llm import Ollama, LLMError
from .auditor import SYSTEM, auditor_prompt, parse_response
from .rag import load_default, context_for
from .verifier import verify
from . import report

MAX_CONSECUTIVE_ERRORS = 3


def scan(args, log=print):
    t0 = time.time()
    cands = split_path(args.path)
    log(f"{len(cands)} fonksiyon/parca bulundu (riskliden aza siralandi)")
    if args.dry_run:
        for i, c in enumerate(cands, 1):
            log(f"{i:3d}. puan={c.score:5.1f}  {os.path.basename(c.file)}:{c.name}  [{', '.join(c.tags)}]")
        return []

    store = None if args.no_rag else load_default(args.rag_dir)          # scan basinda 1 kez
    rag_info = f"{store.N} kayit" if store else "kapali"
    log(f"RAG: {rag_info}")
    client = Ollama(args.model, host=args.host)
    os.makedirs(args.out, exist_ok=True)
    jl = open(os.path.join(args.out, "findings.jsonl"), "w", encoding="utf-8")

    findings, scanned, errors, consec, dropped, bad_json = [], 0, 0, 0, 0, 0
    try:
        for cand in cands:
            if args.budget and scanned >= args.budget:
                log("budget doldu, duruyorum"); break
            if args.time_limit and time.time() - t0 > args.time_limit:
                log("sure siniri doldu, duruyorum"); break
            ref = context_for(store, cand.code, lang=cand.lang, tags=cand.tags)
            prompt = auditor_prompt(cand) + ("\n\n" + ref if ref else "")
            try:
                text, st = client.chat(SYSTEM, prompt)
                consec = 0
            except LLMError as e:
                errors += 1; consec += 1
                log(f"LLM hatasi ({consec}/{MAX_CONSECUTIVE_ERRORS}): {e}")
                if consec >= MAX_CONSECUTIVE_ERRORS:
                    log("ust uste hata: tarama durduruldu (Ollama calisiyor mu? `ollama serve`)")
                    break
                continue
            scanned += 1
            fs, d, bad = parse_response(text, cand, model=args.model)
            dropped += d; bad_json += bad
            for f in fs:
                if args.verify:
                    f = verify(f, cand)
                findings.append(f)
                jl.write(json.dumps(f.to_dict(), ensure_ascii=False) + "\n"); jl.flush()
            log(f"[{scanned}/{len(cands)}] {os.path.basename(cand.file)}:{cand.name} "
                f"-> {len(fs)} bulgu ({st['tok_per_s']} tok/s)")
    except KeyboardInterrupt:
        log("Ctrl+C: o ana kadarki sonuclar yaziliyor")
    finally:
        jl.close()
        meta = dict(model=args.model, scanned=scanned, total=len(cands), errors=errors,
                    dropped=dropped, bad_json=bad_json, rag=rag_info,
                    seconds=round(time.time() - t0, 1))
        report.write_json(findings, os.path.join(args.out, "findings.json"))
        report.write_markdown(findings, meta, os.path.join(args.out, "report.md"))
        with open(os.path.join(args.out, "run.json"), "w") as f:
            json.dump(meta, f, indent=2)
    log(f"bitti: {len(findings)} bulgu -> {args.out}/findings.json, report.md")
    return findings


def doctor(args, log=print):
    """Ollama + model + hiz + GPU'ya sigma kontrolu."""
    c = Ollama(args.model, host=args.host)
    try:
        names = c.models()
    except LLMError as e:
        log(f"Ollama'ya ulasilamadi: {e}\n -> `ollama serve` calistir"); return 1
    log(f"Ollama OK, {len(names)} model: {', '.join(names) or '-'}")
    if args.model not in names and f"{args.model}:latest" not in names:
        log(f"UYARI: {args.model} yuklu degil -> ollama pull {args.model}"); return 1
    snippet = "void f(char *s){ char buf[16]; strcpy(buf, s); }"
    try:
        c.chat("Reply with JSON only.", f'Is this C code vulnerable? {snippet} Reply {{"vulnerable":true|false}}')
        _, st = c.chat("Reply with JSON only.", f'Name the CWE for: {snippet}. Reply {{"cwe":"CWE-x"}}')
    except LLMError as e:
        log(f"Model cevap vermedi: {e}"); return 1
    log(f"hiz: {st['tok_per_s']} token/sn")
    for m in c.running():
        size, vram = m.get("size", 0), m.get("size_vram", 0)
        if size:
            log(f"{m.get('name')}: %{round(100 * vram / size)} GPU'da ({vram / 1e9:.1f}/{size / 1e9:.1f} GB)")
    return 0
