"""Build the graded deliverable rag.zip (run after any change to zdscan/, rag/, openwebui/, docs/):

    python tools/build_owui.py        # first, so the Open WebUI Function is current
    python tools/build_rag_zip.py     # writes rag.zip in the repository root
    python tools/build_rag_zip.py --check   # exit 1 if the committed rag.zip is out of date

The archive is reproducible: fixed timestamps, sorted entries, and LF line endings for text files
(so Bash scripts work in Ubuntu/WSL even when Git checked them out with CRLF on Windows).
Everything lives under one top-level folder, zdscan_rag/.
"""
import argparse
import io
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOP = "zdscan_rag"
STAMP = (2026, 1, 1, 0, 0, 0)

# (path inside the zip, source path in the repository)
FILES = [
    ("TUTORIAL.md", "docs/TUTORIAL.md"),
    ("LICENSE", "LICENSE"),
    ("rag/patterns.jsonl", "rag/patterns.jsonl"),
    ("rag/catalogs.jsonl", "rag/catalogs.jsonl"),
    ("rag/kb.jsonl", "rag/kb.jsonl"),
    ("rag/seed_kb.jsonl", "rag/seed_kb.jsonl"),
    ("rag/cve_seed.jsonl", "rag/cve_seed.jsonl"),
    ("openwebui/zdscan_openwebui.py", "openwebui/zdscan_openwebui.py"),
    ("openwebui/pipe_template.py", "openwebui/pipe_template.py"),
    ("openwebui/Modelfile", "openwebui/Modelfile"),
    ("examples/invoice_service.py", "examples/invoice_service.py"),
    ("examples/cleanup.sh", "examples/cleanup.sh"),
    ("examples/expected.json", "examples/expected.json"),
    ("tools/build_owui.py", "tools/build_owui.py"),
    ("bench/score.py", "bench/score.py"),
]
ENGINE = ["__init__", "__main__", "agent", "auditor", "baseline", "llm", "pipeline", "rag", "report",
          "schema", "splitter", "verifier"]
FILES += [(f"zdscan/{m}.py", f"zdscan/{m}.py") for m in ENGINE]
TEXT_EXT = {".md", ".py", ".jsonl", ".json", ".sh", ""}
EXECUTABLE = {"examples/cleanup.sh"}


def build_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for arc, src in sorted(FILES):
            with open(os.path.join(ROOT, src), "rb") as f:
                data = f.read()
            if os.path.splitext(src)[1] in TEXT_EXT:
                data = data.replace(b"\r\n", b"\n")
            info = zipfile.ZipInfo(f"{TOP}/{arc}", date_time=STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = ((0o755 if arc in EXECUTABLE else 0o644) | 0o100000) << 16
            z.writestr(info, data)
    return buf.getvalue()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="only verify that rag.zip is up to date")
    a = ap.parse_args(argv)
    data = build_bytes()
    path = os.path.join(ROOT, "rag.zip")
    if a.check:
        current = open(path, "rb").read() if os.path.exists(path) else b""
        if current != data:
            print("rag.zip is OUT OF DATE: run python tools/build_owui.py && python tools/build_rag_zip.py")
            return 1
        print("rag.zip is up to date")
        return 0
    with open(path, "wb") as f:
        f.write(data)
    print(f"rag.zip: {len(FILES)} files, {len(data) / 1024:.0f} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
