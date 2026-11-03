import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv=None):
    from .pipeline import scan, doctor
    ap = argparse.ArgumentParser(prog="zdscan", description="Internetsiz yerel LLM ile acik tarayici")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("doctor", help="Ollama/model/hiz kontrolu")
    d.add_argument("--model", default="qwen2.5-coder:3b")
    d.add_argument("--host")

    s = sub.add_parser("scan", help="dosya/klasor tara")
    s.add_argument("path")
    s.add_argument("--model", default="qwen2.5-coder:3b")
    s.add_argument("--host")
    s.add_argument("--out", default="out")
    s.add_argument("--budget", type=int, help="en fazla kac fonksiyon taransin")
    s.add_argument("--time-limit", type=float, help="saniye")
    s.add_argument("--dry-run", action="store_true", help="LLM yok, sadece siralama")
    s.add_argument("--no-rag", action="store_true")
    s.add_argument("--rag-dir", default=os.path.join(ROOT, "rag"))
    s.add_argument("--verify", action="store_true", help="verifier'i calistir (stub)")

    a = ap.parse_args(argv)
    if a.cmd == "doctor":
        return doctor(a)
    scan(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
