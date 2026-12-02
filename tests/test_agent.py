"""Agent steps (profile -> audit -> critic -> fix) with a scripted fake client: no Ollama needed."""
import json, os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from zdscan import agent
from zdscan.auditor import unit_prefix, auditor_prompt
from zdscan.llm import LLMError
from zdscan.pipeline import analyze_candidate
from zdscan.rag import load_default
from zdscan.splitter import split_text

CODE = """def transfer(user, to_id, amount):
    if amount > user.balance:
        abort(400)
    user.balance -= amount
    Account.get(to_id).balance += amount
"""


class FakeClient:
    """Replies by step; records the prompts it saw."""
    def __init__(self, replies):
        self.replies, self.prompts = replies, []

    def chat(self, system, prompt, num_predict=None, fmt=None):
        self.prompts.append(prompt)
        step = prompt.split("\nSTEP: ")[1].split("\n")[0]
        r = self.replies.get(step)
        if isinstance(r, Exception):
            raise r
        return json.dumps(r), {"tok_per_s": 1.0}


AUDIT = {"findings": [{"line": 4, "evidence": "user.balance -= amount", "cwe": "CWE-1284", "severity": "high",
                       "title": "Negative amount", "attacker_path": "amount=-100", "explanation": "e",
                       "fix": "", "confidence": 0.6}]}
PROFILE = {"purpose": "moves money between accounts", "attacker_inputs": ["amount", "to_id"],
           "sensitive_operations": ["changes balances"], "existing_checks": ["amount <= balance"],
           "suspicions": ["negative amount"]}


class T(unittest.TestCase):
    def setUp(self):
        self.cand = split_text(CODE, "bank.py")[0]

    def test_all_steps_share_prefix(self):
        p = unit_prefix(self.cand, "n1")
        for prompt in (agent.profile_prompt(self.cand, "n1"), auditor_prompt(self.cand, nonce="n1"),
                       agent.critic_prompt(self.cand, "n1", []), ):
            self.assertTrue(prompt.startswith(p))

    def test_full_flow_keeps_real_finding_and_fills_fix(self):
        c = FakeClient({"PROFILE": PROFILE, "AUDIT": AUDIT,
                        "CRITIC": {"verdicts": [{"id": 1, "verdict": "real", "guard_line": "", "reason": "r"}]},
                        "FIX": {"fix": "if amount <= 0 or amount > user.balance: abort(400)", "note": "n"}})
        fs, info = analyze_candidate(self.cand, c, None, mode="full")
        steps = [p.split("\nSTEP: ")[1].split("\n")[0] for p in c.prompts]
        self.assertEqual(steps, ["PROFILE", "AUDIT", "CRITIC", "FIX"])
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].confidence, 0.7)                       # +0.1 from critic
        self.assertIn("amount <= 0", fs[0].fix)
        self.assertIn("moves money", c.prompts[1])                    # profile shown to auditor
        self.assertEqual(set(info["steps"]), {"profile", "audit", "critic", "fix"})

    def test_critic_needs_real_guard_line(self):
        fake_guard = {"verdicts": [{"id": 1, "verdict": "false_positive", "guard_line": "if amount < 0: abort()",
                                    "reason": "checked"}]}
        fs, info = analyze_candidate(self.cand, FakeClient({"PROFILE": PROFILE, "AUDIT": AUDIT, "CRITIC": fake_guard,
                                                            "FIX": {"fix": "x" * 20, "note": ""}}), None)
        self.assertEqual(len(fs), 1)                                  # invented guard: kept
        self.assertEqual(fs[0].confidence, 0.42)                      # but doubted (0.6 * 0.7)
        real_guard = {"verdicts": [{"id": 1, "verdict": "false_positive", "guard_line": "if amount > user.balance:",
                                    "reason": "checked"}]}
        fs, info = analyze_candidate(self.cand, FakeClient({"PROFILE": PROFILE, "AUDIT": AUDIT, "CRITIC": real_guard}),
                                     None)
        self.assertEqual(fs, [])                                      # quoted line exists: dropped
        self.assertEqual(len(info["refuted"]), 1)

    def test_static_findings_bypass_critic(self):
        cand = split_text('import os\ndef f(h):\n    os.system("ping " + h)\n', "p.py")[0]
        audit = {"findings": [{"line": 3, "evidence": 'os.system("ping " + h)', "cwe": "CWE-78",
                               "severity": "high", "title": "t", "attacker_path": "p", "explanation": "e",
                               "fix": "subprocess.run(['ping', h])", "confidence": 0.6}]}
        critic = {"verdicts": [{"id": 1, "verdict": "false_positive", "guard_line": "def f(h):", "reason": "r"}]}
        fs, info = analyze_candidate(cand, FakeClient({"PROFILE": PROFILE, "AUDIT": audit, "CRITIC": critic}), None)
        self.assertEqual([(f.cwe, f.detector) for f in fs], [("CWE-78", "static")])

    def test_fast_mode_single_call(self):
        c = FakeClient({"AUDIT": AUDIT})
        fs, info = analyze_candidate(self.cand, c, None, mode="fast")
        self.assertEqual(len(c.prompts), 1)
        self.assertEqual(len(fs), 1)

    def test_ollama_error_in_profile_stops_unit(self):
        c = FakeClient({"PROFILE": LLMError("down")})
        fs, info = analyze_candidate(self.cand, c, None)
        self.assertEqual(len(c.prompts), 1)
        self.assertIn("down", info["error"])

    def test_profile_feeds_retrieval(self):
        store = load_default(os.path.join(ROOT, "rag"))
        c = FakeClient({"PROFILE": PROFILE, "AUDIT": {"findings": []}})
        analyze_candidate(self.cand, c, store)
        self.assertIn("[PATTERN CWE-1284]", c.prompts[1])           # business-quantity card retrieved


if __name__ == "__main__":
    unittest.main()
