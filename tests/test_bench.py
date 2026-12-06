"""Benchmark tooling: scoring rules, the zero-day bench layout, and run_bench end to end (mock model)."""
import json, os, sys, tempfile, threading, unittest
from http.server import HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "bench"), os.path.join(ROOT, "tests")]
from score import score
import run_bench
import mock_ollama
from zdscan.splitter import split_path


class T(unittest.TestCase):
    def test_score_accepts_cwe_lists_and_ignores_unlabeled(self):
        truth = {"vulnerable": [{"file": "a.py", "function": "f", "cwe": ["CWE-639", "CWE-862"]}],
                 "safe": [{"file": "a.py", "function": "g"}]}
        found = [{"file": "x/a.py", "function": "f", "cwe": "CWE-862", "detector": "llm"},
                 {"file": "a.py", "function": "<top-level>", "cwe": "CWE-798", "detector": "static"}]
        s = score(truth, found)
        self.assertEqual((s["found"], s["cwe_correct"], s["precision"], s["found_by_llm"]), (1, 1, 1.0, 1))
        self.assertEqual(s["alarms_on_unlabeled"], ["a.py:<top-level>"])

    def test_zeroday_truth_matches_code(self):
        truth = json.load(open(os.path.join(ROOT, "bench/zeroday/truth.json"), encoding="utf-8"))
        units = {(os.path.basename(c.file), c.name) for c in split_path(os.path.join(ROOT, "bench/zeroday"))}
        for case in truth["vulnerable"] + truth["safe"]:
            self.assertIn((case["file"], case["function"]), units)
        self.assertGreaterEqual(len(truth["vulnerable"]), 20)

    def test_static_rules_have_no_false_alarms_on_zeroday_twins(self):
        with tempfile.TemporaryDirectory() as out:
            s = run_bench.run("zeroday", "static", "none", None, False, out)
        self.assertEqual(s["false_alarms_on_safe"], [])

    def test_run_bench_with_mock_model(self):
        srv = HTTPServer(("127.0.0.1", 0), mock_ollama.H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            mock_ollama.STEPS.clear()
            with tempfile.TemporaryDirectory() as out:
                rows = run_bench.main(["--bench", "textbook", "--configs", "fast-rag", "full-rag",
                                       "--model", "mock", "--host", f"http://127.0.0.1:{srv.server_port}",
                                       "--out", out])
                self.assertTrue(os.path.exists(os.path.join(out, "textbook", "summary.md")))
        finally:
            srv.shutdown()
        self.assertEqual([r["config"] for r in rows], ["fast-rag", "full-rag"])
        self.assertEqual(rows[1]["found"], 8)
        for step in ("PROFILE", "AUDIT", "CRITIC", "FIX"):
            self.assertIn(step, mock_ollama.STEPS)


if __name__ == "__main__":
    unittest.main()
