"""MITRE CWE XML -> rag/kb.jsonl  (internet gerektirmez; XML'i bir kez elle indir)

    https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
    python tools/build_kb.py cwec_latest.xml.zip --out rag/kb.jsonl
    python tools/build_kb.py cwec_latest.xml.zip --top25 --out rag/kb.jsonl
"""
import argparse, json, re, zipfile, io
import xml.etree.ElementTree as ET

TOP25 = {79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269,
         502, 200, 863, 918, 119, 476, 798, 190, 400, 306}
LANGS = {"c", "c++", "java", "python", "php", "javascript", "c#", "go", "rust", "perl", "ruby"}
NORM = {"c++": "cpp", "c#": "csharp"}


def local(tag):
    return tag.split("}")[-1]


def text_of(el):
    if el is None:
        return ""
    def walk(e):
        s = e.text or ""
        for c in e:
            s += "\n" if local(c.tag) == "br" else walk(c)
            s += c.tail or ""
        return s
    return walk(el).strip()


def child(el, name):
    return next((c for c in el if local(c.tag) == name), None)


def children(el, name):
    return [c for c in el if local(c.tag) == name]


def clean(s):
    return re.sub(r"\s+", " ", s or "").strip()


def load_root(path):
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            name = next(n for n in z.namelist() if n.endswith(".xml"))
            return ET.parse(io.BytesIO(z.read(name))).getroot()
    return ET.parse(path).getroot()


def weakness_records(w):
    cwe = f"CWE-{int(w.get('ID'))}"
    name = w.get("Name", "")
    full = (clean(text_of(child(w, "Description"))) + " " +
            clean(text_of(child(w, "Extended_Description")))).strip()[:900]
    cves = []
    obs = child(w, "Observed_Examples")
    if obs is not None:
        for o in children(obs, "Observed_Example"):
            ref = child(o, "Reference")
            if ref is not None and ref.text:
                cves.append(ref.text.strip())
    mit_txt = ""
    mit = child(w, "Potential_Mitigations")
    if mit is not None and children(mit, "Mitigation"):
        mit_txt = clean(text_of(child(children(mit, "Mitigation")[0], "Description")))[:300]
    base = {"cwe": cwe, "name": name, "keywords": [], "cves": cves[:5],
            "mitigation": mit_txt, "source": "cwe-mitre"}
    out = [{**base, "id": cwe, "desc": full, "lang": "", "bad": "", "good": ""}]
    n = 0
    demos = child(w, "Demonstrative_Examples")
    for de in (children(demos, "Demonstrative_Example") if demos is not None else []):
        bad = good = lang = ""
        intro = clean(text_of(child(de, "Intro_Text")))
        for ec in children(de, "Example_Code"):
            nature = (ec.get("Nature") or "").lower()
            l = (ec.get("Language") or "").lower()
            code = text_of(ec)
            if not code:
                continue
            if nature.startswith("bad") and not bad:
                bad, lang = code, l or lang
            elif nature.startswith("good") and not good:
                good, lang = code, lang or l
        if bad and lang in LANGS:
            n += 1
            out.append({**base, "id": f"{cwe}#{n}", "desc": (intro or full)[:600],
                        "lang": NORM.get(lang, lang), "bad": bad[:1500], "good": good[:1500]})
    return out


def build(path, top25=False, ids=None):
    recs = []
    for el in load_root(path).iter():
        if local(el.tag) != "Weakness" or el.get("Status", "").lower() == "deprecated":
            continue
        cid = int(el.get("ID"))
        if (top25 and cid not in TOP25) or (ids and cid not in ids):
            continue
        recs.extend(weakness_records(el))
    return recs


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("xml")
    ap.add_argument("--out", default="rag/kb.jsonl")
    ap.add_argument("--top25", action="store_true")
    ap.add_argument("--ids", type=int, nargs="*")
    ap.add_argument("--extra", nargs="*", default=[], help="ek jsonl (ayni sema)")
    a = ap.parse_args(argv)
    recs = build(a.xml, a.top25, set(a.ids or []))
    for p in a.extra:
        with open(p, encoding="utf-8") as f:
            recs += [json.loads(l) for l in f if l.strip()]
    with open(a.out, "w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(recs)} kayit yazildi ({sum(1 for r in recs if r['bad'])} kodlu) -> {a.out}")


if __name__ == "__main__":
    main()
