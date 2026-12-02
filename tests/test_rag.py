import json, os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
from zdscan.rag import RagStore, tokenize, format_context, context_for, retrieve, load_default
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
        self.assertEqual(len(recs), 2)  # deprecated entry skipped; general record + 1 example
        self.assertEqual(recs[1]["lang"], "c"); self.assertIn("strcpy", recs[1]["bad"])
        self.assertIn("CVE-2000-0001", recs[0]["cves"])

    # Zero-day style probes: no classic sink names; the right mistake shape must come first.
    NOVEL = [
        ("int idx = atoi(req); table[idx] = val;", "c", "CWE-129"),
        ("unsigned short n = hdr->len; char *b = malloc(n); memcpy(b, data, hdr->len);", "c", "CWE-130"),
        ("def get_invoice(invoice_id): return db.query(Invoice).get(invoice_id).to_json()", "python", "CWE-639"),
        ("for m in zf.namelist(): open(os.path.join(dest, m), 'wb').write(zf.read(m))", "python", "CWE-22"),
        ("payload = jwt.decode(token, options={'verify_signature': False})", "python", "CWE-347"),
        ('rm -rf $DIR/$1; eval "$CMD"', "shell", "CWE-73"),
        ("function merge(a,b){ for (const k in b) { if (typeof b[k]==='object') merge(a[k],b[k]); else a[k]=b[k]; } }",
         "javascript", "CWE-1321"),
        ("if (acct.balance >= amt) { acct.balance -= amt; save(acct); }", "java", "CWE-362"),
        ("return redirect(request.args.get('next'))", "python", "CWE-601"),
    ]

    def test_novel_probes_full_kb(self):
        store = load_default(os.path.join(ROOT, "rag"))
        ok = 0
        for code, lang, cwe in self.NOVEL:
            hits = retrieve(store, code, lang=lang)
            if hits and hits[0]["cwe"] == cwe and hits[0].get("kind") == "pattern":
                ok += 1
            else:
                print("NOVEL MISS", cwe, [h["cwe"] for h in hits])
        print(f"novel top-1 = {ok}/{len(self.NOVEL)}")
        self.assertGreaterEqual(ok, len(self.NOVEL) - 1)

    def test_hardware_cwes_filtered(self):
        store = load_default(os.path.join(ROOT, "rag"))
        self.assertFalse(any(d.get("cwe") in ("CWE-1422", "CWE-1189") for d in store.docs))

    def test_profile_steers_retrieval(self):
        store = load_default(os.path.join(ROOT, "rag"))
        code = "def show(req, n):\n    return db.fetch(n)"
        hits = retrieve(store, code, lang="python",
                        profile="Loads a record by an id from the request and returns it; no owner check.")
        self.assertIn("CWE-639", [h["cwe"] for h in hits])

    def test_catalog_in_context(self):
        store = load_default(os.path.join(ROOT, "rag"))
        ctx = context_for(store, "eval \"$1\"", "shell")
        self.assertIn("LANGUAGE NOTES: shell", ctx)
        self.assertIn("[PATTERN", ctx)


if __name__ == "__main__":
    unittest.main(verbosity=2)
