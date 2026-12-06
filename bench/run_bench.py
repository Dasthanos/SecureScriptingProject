"""Run the scanner in several configurations and compare them in one table.

    python bench/run_bench.py                                  # zero-day bench, qwen2.5-coder:7b
    python bench/run_bench.py --model qwen2.5-coder:3b --cpu
    python bench/run_bench.py --bench textbook --configs static fast-norag fast-rag full-rag

Configurations:
  static       deterministic rules only (no model)
  fast-norag   one audit call per unit, no knowledge base
  fast-rag     one audit call per unit, with retrieval
  full-rag     agent: profile -> retrieve -> audit -> critic -> fix

Writes out_bench/<bench>/<config>/ (report.md, findings.json) and out_bench/<bench>/summary.md.
The comparison "fast-norag vs fast-rag vs full-rag" shows what retrieval and the agent steps add on top
of the same model (CWE accuracy, false alarms the critic disputes).
"""
import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "bench"))

from zdscan.llm import DEFAULT_MODEL           # noqa: E402
from zdscan.pipeline import scan               # noqa: E402
from score import score                        # noqa: E402

BENCHES = {"zeroday": ("bench/zeroday", "bench/zeroday/truth.json"),
           "textbook": ("tests/samples", "bench/truth.json")}
CONFIGS = {"static": dict(static_only=True, no_rag=True, agent="fast"),
           "fast-norag": dict(static_only=False, no_rag=True, agent="fast"),
           "fast-rag": dict(static_only=False, no_rag=False, agent="fast"),
           "full-rag": dict(static_only=False, no_rag=False, agent="full")}


def run(bench, config, model, host, cpu, out_root, quiet=True):
    src, truth_path = BENCHES[bench]
    out = os.path.join(out_root, bench, config)
    args = argparse.Namespace(path=os.path.join(ROOT, src), model=model, host=host, cpu=cpu, out=out,
                              budget=None, time_limit=None, dry_run=False,
                              rag_dir=os.path.join(ROOT, "rag"), **CONFIGS[config])
    t = time.time()
    scan(args, log=(lambda *a, **k: None) if quiet else print)
    secs = round(time.time() - t, 1)
    with open(os.path.join(out, "findings.json"), encoding="utf-8") as f:
        found = json.load(f)
    with open(os.path.join(ROOT, truth_path), encoding="utf-8") as f:
        s = score(json.load(f), found)
    s.update(config=config, seconds=secs)
    return s


def table(rows, bench, model):
    L = [f"# Benchmark: {bench} (model `{model}`)", "",
         "| Config | Found | Recall | Precision | CWE correct | Found with LLM | False alarms on safe (not disputed) | Time (s) |",
         "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        L.append(f"| {r['config']} | {r['found']}/{r['vulnerable']} | {r['recall']:.2f} | {r['precision']:.2f} | "
                 f"{r['cwe_correct']}/{r['found']} | {r['found_by_llm']} | {len(r['false_alarms_on_safe'])} ({len(r['false_alarms_undisputed'])}) | "
                 f"{r['seconds']} |")
    L.append("")
    for r in rows:
        L.append(f"- **{r['config']}** missed: {', '.join(r['missed']) or '-'}; "
                 f"false alarms: {', '.join(r['false_alarms_on_safe']) or '-'}")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", choices=sorted(BENCHES), default="zeroday")
    ap.add_argument("--configs", nargs="+", choices=list(CONFIGS), default=list(CONFIGS))
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--host")
    ap.add_argument("--cpu", action="store_true", help="force CPU-only inference (num_gpu=0)")
    ap.add_argument("--out", default=os.path.join(ROOT, "out_bench"))
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    rows = []
    for c in a.configs:
        print(f"running {a.bench} / {c} ...", flush=True)
        rows.append(run(a.bench, c, a.model, a.host, a.cpu, a.out, quiet=not a.verbose))
    md = table(rows, a.bench, a.model)
    os.makedirs(os.path.join(a.out, a.bench), exist_ok=True)
    with open(os.path.join(a.out, a.bench, "summary.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    return rows


if __name__ == "__main__":
    main()
