import json, os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
from zdscan.rag import RagStore, tokenize, format_context, context_for
import seed_kb, build_kb

STORE = RagStore(seed_kb.SEED)

# (kod parcasi, dil, beklenen CWE ilk 3 icinde)
CASES = [
 ("void f(char *s){ char buf[16]; strcpy(buf, s); }", "c", "CWE-120"),
 ("void log(char *m){ printf(m); }", "c", "CWE-134"),
 ("p = malloc(count * size); memcpy(p, src, count*size);", "c", "CWE-190"),
 ("free(p); use(p->name);", "c", "CWE-416"),
 ("cur.execute(f\"SELECT * FROM users WHERE name='{name}'\")", "python", "CWE-89"),
 ("os.system('ping ' + host)", "python", "CWE-78"),
 ("obj = pickle.loads(request.data)", "python", "CWE-502"),
 ("$r = mysqli_query($db, 'SELECT * FROM u WHERE id=' . $_GET['id']);", "php", "CWE-89"),
 ("el.innerHTML = location.hash;", "javascript", "CWE-79"),
 ("include($_GET['page'].'.php');", "php", "CWE-22"),
 ("requests.get(request.args['url'])", "python", "CWE-918"),
 ("token = str(random.randint(1, 99999))", "python", "CWE-338"),
]

class T(unittest.TestCase):
    def test_tokenize(self):
        self.assertIn("get", tokenize("getUserById")); self.assertIn("strcpy", tokenize("strcpy(a,b)"))
    def test_retrieval_hit_at_3(self):
        ok = 0
        for code, lang, cwe in CASES:
            hits = STORE.search(code, k=3, lang=lang)
            got = [h["cwe"] for h in hits]
            if cwe in got: ok += 1
            else: print("MISS", cwe, got)
        print(f"hit@3 = {ok}/{len(CASES)}")
        self.assertGreaterEqual(ok / len(CASES), 0.9)
    def test_context_limit(self):
        ctx = context_for(STORE, "strcpy(buf, s);", "c", max_chars=900)
        self.assertLessEqual(len(ctx), 904); self.assertIn("CWE-120", ctx)
    def test_no_rag(self):
        self.assertEqual(context_for(None, "x"), "")
    def test_build_kb(self):
        recs = build_kb.build(os.path.join(ROOT, "tests/data/mini_cwe.xml"))
        self.assertEqual(len(recs), 2)  # deprecated atlandi; genel + 1 ornek
        self.assertEqual(recs[1]["lang"], "c"); self.assertIn("strcpy", recs[1]["bad"])
        self.assertIn("CVE-2000-0001", recs[0]["cves"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
