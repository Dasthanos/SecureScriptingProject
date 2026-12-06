"""Pre-submission check. Run from the repository root before sending the GitHub link:

    python tools/check_submission.py

Checks: required files exist, no [PLACEHOLDER] text is left in README.md / LICENSE, rag.zip is up to date
and contains the tutorial, the Open WebUI Function is up to date, and the offline test suite passes.
"""
import os
import re
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

REQUIRED = ["README.md", "LICENSE", "rag.zip", "docs/TUTORIAL.md", "openwebui/zdscan_openwebui.py"]
PLACEHOLDER = re.compile(r"\[(GROUP NUMBER|MEMBER \d[^\]]*|STUDENT ID|e\.g\.[^\]]*|RESULTS:[^\]]*)\]")


def main():
    problems = []
    for p in REQUIRED:
        if not os.path.exists(os.path.join(ROOT, p)):
            problems.append(f"missing file: {p}")
        else:
            tracked = subprocess.run(["git", "ls-files", "--error-unmatch", p], cwd=ROOT, capture_output=True)
            ignored = subprocess.run(["git", "check-ignore", "-q", p], cwd=ROOT, capture_output=True)
            if ignored.returncode == 0:
                problems.append(f"{p} is ignored by .gitignore, so it would never reach GitHub")
            elif tracked.returncode != 0:
                problems.append(f"{p} is not committed yet (git add {p})")
    for p in ("README.md", "LICENSE"):
        path = os.path.join(ROOT, p)
        if os.path.exists(path):
            for n, line in enumerate(open(path, encoding="utf-8"), 1):
                for m in PLACEHOLDER.finditer(line):
                    problems.append(f"{p}:{n}: placeholder not filled: {m.group(0)}")
    if "MIT License" not in open(os.path.join(ROOT, "LICENSE"), encoding="utf-8").read():
        problems.append("LICENSE is not the MIT license")
    if "## License" not in open(os.path.join(ROOT, "README.md"), encoding="utf-8").read():
        problems.append("README.md has no License section")

    import build_owui
    import build_rag_zip
    before = open(os.path.join(ROOT, "openwebui", "zdscan_openwebui.py"), "rb").read()
    build_owui.build_pipe()
    after = open(os.path.join(ROOT, "openwebui", "zdscan_openwebui.py"), "rb").read()
    if before.replace(b"\r\n", b"\n") != after:
        problems.append("openwebui/zdscan_openwebui.py was out of date (now rebuilt): rebuild rag.zip and commit")
    if build_rag_zip.main(["--check"]) != 0:
        problems.append("rag.zip is out of date: python tools/build_rag_zip.py")
    with zipfile.ZipFile(os.path.join(ROOT, "rag.zip")) as z:
        if "zdscan_rag/TUTORIAL.md" not in z.namelist():
            problems.append("rag.zip has no TUTORIAL.md")

    r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT,
                       capture_output=True, text=True)
    if r.returncode != 0:
        problems.append("unit tests fail:\n" + r.stderr[-2000:])

    if problems:
        print("NOT READY:")
        for p in problems:
            print(" -", p)
        return 1
    print("READY: all submission checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
