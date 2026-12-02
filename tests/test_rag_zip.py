"""rag.zip: required content, no bloat, reproducible, and it runs standalone after unzipping."""
import io, json, os, re, subprocess, sys, tempfile, unittest, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import build_rag_zip

REQUIRED = ["TUTORIAL.md", "LICENSE", "zdscan/__main__.py", "zdscan/rag.py", "zdscan/agent.py",
            "rag/patterns.jsonl", "rag/catalogs.jsonl", "rag/kb.jsonl", "openwebui/zdscan_openwebui.py",
            "openwebui/Modelfile", "examples/invoice_service.py", "examples/cleanup.sh", "examples/expected.json",
            "bench/score.py"]


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = build_rag_zip.build_bytes()
        cls.z = zipfile.ZipFile(io.BytesIO(cls.data))
        cls.names = [n[len("zdscan_rag/"):] for n in cls.z.namelist()]

    def test_required_files_and_single_top_folder(self):
        self.assertTrue(all(n.startswith("zdscan_rag/") for n in self.z.namelist()))
        for r in REQUIRED:
            self.assertIn(r, self.names)

    def test_no_bloat(self):
        for n in self.names:
            self.assertFalse(re.search(r"(^|/)(tests|out\w*|__pycache__|\.git)(/|$)|\.pyc$", n), n)
        self.assertLess(len(self.data), 1_500_000)

    def test_reproducible_and_lf(self):
        self.assertEqual(self.data, build_rag_zip.build_bytes())
        self.assertNotIn(b"\r\n", self.z.read("zdscan_rag/examples/cleanup.sh"))

    def test_tutorial_references_existing_files(self):
        tut = self.z.read("zdscan_rag/TUTORIAL.md").decode("utf-8")
        for path in set(re.findall(r"\b((?:examples|openwebui|bench|tools|zdscan|rag)/[\w./-]+\.(?:py|sh|jsonl|json))\b", tut)):
            self.assertIn(path, self.names, f"TUTORIAL mentions {path} but it is not in rag.zip")
        for section in ("Ollama + Open WebUI", "Ubuntu on WSL", "Example run", "What must be detected"):
            self.assertIn(section, tut)

    def test_runs_standalone_after_unzip(self):
        with tempfile.TemporaryDirectory() as d:
            self.z.extractall(d)
            root = os.path.join(d, "zdscan_rag")
            out = os.path.join(d, "out")
            r = subprocess.run([sys.executable, "-m", "zdscan", "scan", "examples", "--static-only", "--out", out],
                               cwd=root, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "findings.json"), encoding="utf-8") as f:
                found = json.load(f)
            self.assertEqual(sorted(f["cwe"] for f in found), ["CWE-494", "CWE-73", "CWE-78"])
            s = subprocess.run([sys.executable, "bench/score.py", "examples/expected.json",
                                os.path.join(out, "findings.json")], cwd=root, capture_output=True, text=True)
            self.assertIn("found: 3/5", s.stdout)
            self.assertIn("false alarms on safe twins: -", s.stdout)


if __name__ == "__main__":
    unittest.main()
