import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv=None):
    from .pipeline import scan, doctor
    from .llm import DEFAULT_MODEL, FAST_MODEL
    ap = argparse.ArgumentParser(prog="zdscan", description="Offline vulnerability scanner (local LLM + RAG)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("doctor", help="check Ollama, the model and its speed")
    d.add_argument("--model", default=DEFAULT_MODEL)
    d.add_argument("--host", help="Ollama URL (default: $OLLAMA_HOST or http://127.0.0.1:11434)")
    d.add_argument("--cpu", action="store_true", help="force CPU-only inference (num_gpu=0)")

    s = sub.add_parser("scan", help="scan a file or folder")
    s.add_argument("path")
    s.add_argument("--model", default=DEFAULT_MODEL)
    s.add_argument("--fast", action="store_true", help=f"use {FAST_MODEL} (faster, less accurate)")
    s.add_argument("--host", help="Ollama URL (default: $OLLAMA_HOST or http://127.0.0.1:11434)")
    s.add_argument("--cpu", action="store_true", help="force CPU-only inference (num_gpu=0)")
    s.add_argument("--out", default="out")
    s.add_argument("--budget", type=int, help="max units sent to the LLM (rest: deterministic rules only)")
    s.add_argument("--time-limit", type=float, help="seconds; after this, deterministic rules only")
    s.add_argument("--dry-run", action="store_true", help="no analysis, only split + ranking")
    s.add_argument("--static-only", action="store_true", help="no LLM, deterministic rules only")
    s.add_argument("--agent", choices=("full", "fast"), default="full",
                   help="full: profile -> retrieve -> audit -> critic -> fix (default); fast: one audit call per unit")
    s.add_argument("--no-rag", action="store_true")
    s.add_argument("--rag-dir", default=os.path.join(ROOT, "rag"))
    s.add_argument("--verify", action="store_true", help="run the verifier (stub)")

    a = ap.parse_args(argv)
    if a.cmd == "doctor":
        return doctor(a)
    if a.fast:
        a.model = FAST_MODEL
    scan(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
