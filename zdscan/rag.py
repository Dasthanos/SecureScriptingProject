"""Yerel RAG: saf Python BM25, internet ve ek kutuphane gerektirmez.

    store = RagStore.load("rag/kb.jsonl", "rag/seed_kb.jsonl")
    ctx   = context_for(store, fonksiyon_kodu, lang="c", tags=["strcpy"])
"""
import json, math, re, argparse, sys, os
from collections import Counter

STOP = {"the", "a", "an", "of", "to", "and", "or", "in", "is", "it", "for", "if",
        "else", "return", "this", "that", "with", "as", "by", "on", "be", "are",
        "from", "can", "may", "not", "int", "var", "let", "def", "void", "self"}
_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
LANG_ALIAS = {"c++": "cpp", "cc": "cpp", "js": "javascript", "node": "javascript",
              "py": "python", "python3": "python", "h": "c", "hpp": "cpp",
              "cs": "csharp", "c#": "csharp", "golang": "go", "rs": "rust",
              "ts": "javascript", "typescript": "javascript"}
EXT_LANG = {".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
            ".py": "python", ".php": "php", ".java": "java", ".js": "javascript",
            ".ts": "javascript", ".go": "go", ".rs": "rust", ".cs": "csharp"}


def norm_lang(lang):
    if not lang:
        return None
    l = lang.strip().lower()
    return LANG_ALIAS.get(l, l)


def tokenize(text):
    """strcpy, os.system, getUserById -> butun + parcali tokenlar."""
    out = []
    for ident in _ID.findall(text or ""):
        low = ident.lower()
        if low not in STOP and len(low) > 1:
            out.append(low)
        parts = [p.lower() for p in _CAMEL.findall(ident.replace("_", " "))]
        if len(parts) > 1:
            out.extend(p for p in parts if p not in STOP and len(p) > 1)
    return out


class RagStore:
    def __init__(self, docs, k1=1.5, b=0.75):
        self.docs, self.k1, self.b = docs, k1, b
        self.tf, self.dl, df = [], [], Counter()
        for d in docs:
            kw = " ".join(d.get("keywords", []))
            text = " ".join([d.get("name", ""), d.get("name", ""), kw, kw,
                             d.get("desc", ""), d.get("bad", "")])
            toks = tokenize(text)
            c = Counter(toks)
            self.tf.append(c)
            self.dl.append(len(toks))
            df.update(c.keys())
        self.N = len(docs)
        self.avgdl = (sum(self.dl) / self.N) if self.N else 1.0
        self.idf = {t: math.log(1 + (self.N - n + 0.5) / (n + 0.5)) for t, n in df.items()}

    @classmethod
    def load(cls, *paths):
        docs = []
        for p in paths:
            with open(p, encoding="utf-8") as f:
                docs += [json.loads(l) for l in f if l.strip()]
        return cls(docs)

    def search(self, query, k=3, lang=None, tags=None, lang_boost=1.4, min_score=0.5):
        lang = norm_lang(lang)
        q = tokenize(query)
        if tags:
            q += tokenize(" ".join(tags)) * 2
        qc = Counter(q)
        scored = []
        for i, d in enumerate(self.docs):
            tf, dl, s = self.tf[i], self.dl[i], 0.0
            for t, qn in qc.items():
                f = tf.get(t)
                if f:
                    denom = f + self.k1 * (1 - self.b + self.b * dl / self.avgdl)
                    s += self.idf.get(t, 0) * (f * (self.k1 + 1) / denom) * (1 + math.log(qn))
            if s <= 0:
                continue
            if lang and norm_lang(d.get("lang")) == lang:
                s *= lang_boost
            scored.append((s, i))
        scored.sort(reverse=True)
        hits, seen = [], set()
        for s, i in scored:
            if s < min_score:
                break
            d = self.docs[i]
            if d.get("id") in seen:
                continue
            seen.add(d.get("id"))
            hits.append({**d, "score": round(s, 3)})
            if len(hits) >= k:
                break
        return hits


def _clip(s, n):
    s = (s or "").strip()
    return s if len(s) <= n else s[:n].rstrip() + " ..."


def format_context(hits, max_chars=1800):
    if not hits:
        return ""
    parts = ["REFERENCE KNOWLEDGE (known weakness patterns; use only if relevant):"]
    for h in hits:
        blk = [f"[{h.get('cwe', 'CWE-?')}] {h.get('name', '')}",
               f"Why: {_clip(h.get('desc'), 260)}"]
        if h.get("cves"):
            blk.append("Real cases: " + ", ".join(h["cves"][:3]))
        if h.get("bad"):
            blk.append("Vulnerable pattern:\n" + _clip(h["bad"], 380))
        if h.get("good"):
            blk.append("Safe pattern:\n" + _clip(h["good"], 380))
        parts.append("\n".join(blk))
    return _clip("\n---\n".join(parts), max_chars)


def context_for(store, code, lang=None, tags=None, k=3, max_chars=1800):
    """Tek cagri: fonksiyon kodu -> prompt'a eklenecek metin. store None ise bos doner (--no-rag)."""
    if store is None:
        return ""
    return format_context(store.search(code[:3000], k=k, lang=lang, tags=tags), max_chars)


def default_kb_paths(root="rag"):
    return [p for p in (os.path.join(root, n) for n in ("kb.jsonl", "seed_kb.jsonl", "cve_seed.jsonl")) if os.path.exists(p)]


def load_default(root="rag"):
    paths = default_kb_paths(root)
    return RagStore.load(*paths) if paths else None


def _main(argv=None):
    ap = argparse.ArgumentParser(description="RAG arama / demo")
    ap.add_argument("--kb", nargs="*")
    ap.add_argument("--file")
    ap.add_argument("--query", default="")
    ap.add_argument("--lang")
    ap.add_argument("-k", type=int, default=3)
    ap.add_argument("--stats", action="store_true")
    a = ap.parse_args(argv)
    paths = a.kb or default_kb_paths()
    if not paths:
        sys.exit("KB yok. Once: python tools/seed_kb.py")
    store = RagStore.load(*paths)
    if a.stats:
        langs = Counter(norm_lang(d.get("lang")) or "-" for d in store.docs)
        print(f"kayit: {store.N} | benzersiz CWE: {len({d.get('cwe') for d in store.docs})} "
              f"| kodlu kayit: {sum(1 for d in store.docs if d.get('bad'))}")
        print("diller:", dict(langs.most_common()))
        print("kaynaklar:", dict(Counter(d.get("source", "-") for d in store.docs).most_common()))
        return
    q = a.query
    if a.file:
        q += open(a.file, encoding="utf-8", errors="ignore").read()
        a.lang = a.lang or EXT_LANG.get(os.path.splitext(a.file)[1].lower())
    hits = store.search(q, k=a.k, lang=a.lang)
    for h in hits:
        print(f"{h['score']:7.2f}  {h['cwe']:8} {h['name']}  ({h.get('lang') or '-'})")
    print("\n" + format_context(hits))


if __name__ == "__main__":
    _main()
