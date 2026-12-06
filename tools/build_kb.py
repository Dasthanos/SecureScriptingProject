"""MITRE CWE XML -> rag/kb.jsonl  (offline: download the XML once by hand while building the KB)

    https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
    python tools/build_kb.py cwec_latest.xml.zip --out rag/kb.jsonl
    python tools/build_kb.py cwec_latest.xml.zip --top25 --out rag/kb.jsonl
"""
import argparse, json, re, zipfile, io
import xml.etree.ElementTree as ET

TOP25 = {79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269,
         502, 200, 863, 918, 119, 476, 798, 190, 400, 306}
LANGS = {"c", "c++", "java", "python", "php", "javascript", "c#", "go", "rust", "perl", "ruby"}

# Hardware-design weaknesses (CWE view 1194) and documentation/code-quality-only entries.
# They cannot be found by reading application code and they pollute retrieval
# (e.g. CWE-1422 "transient execution" outranked CWE-787 for an array-index bug).
HARDWARE = {1037, 1189, 1190, 1191, 1192, 1193, 1209, 1221, 1222, 1223, 1224, 1231, 1232, 1233, 1234,
            1239, 1242, 1243, 1244, 1245, 1246, 1247, 1248, 1251, 1252, 1253, 1254, 1255, 1256, 1257,
            1258, 1259, 1260, 1261, 1262, 1263, 1264, 1266, 1267, 1268, 1270, 1271, 1272, 1273, 1274,
            1276, 1277, 1278, 1279, 1280, 1281, 1282, 1283, 1290, 1291, 1292, 1294, 1296, 1297, 1298,
            1299, 1300, 1301, 1302, 1303, 1304, 1310, 1311, 1312, 1313, 1314, 1315, 1316, 1317, 1318,
            1319, 1320, 1323, 1326, 1328, 1330, 1331, 1332, 1334, 1338, 1342, 1351, 1384, 1420, 1421,
            1422, 1423, 1431, 1461}
QUALITY_ONLY = set(range(1040, 1131))      # "Insufficient Technical Documentation", "Excessive ..." etc.


def is_relevant(rec):
    """True if a KB record describes something detectable in application code."""
    try:
        cid = int(str(rec.get("cwe", "")).split("-")[1])
    except (IndexError, ValueError):
        return True
    return cid not in HARDWARE and cid not in QUALITY_ONLY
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
        recs.extend(r for r in weakness_records(el) if is_relevant(r))
    return recs


def refilter(path):
    """Apply is_relevant() to an existing KB file in place (no XML needed)."""
    with open(path, encoding="utf-8") as f:
        recs = [json.loads(l) for l in f if l.strip()]
    keep = [r for r in recs if is_relevant(r)]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for r in keep:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return len(recs), len(keep)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("xml", nargs="?")
    ap.add_argument("--out", default="rag/kb.jsonl")
    ap.add_argument("--top25", action="store_true")
    ap.add_argument("--ids", type=int, nargs="*")
    ap.add_argument("--extra", nargs="*", default=[], help="extra JSONL files with the same schema")
    ap.add_argument("--refilter", metavar="JSONL", help="drop hardware/quality-only CWEs from an existing KB file")
    a = ap.parse_args(argv)
    if a.refilter:
        before, after = refilter(a.refilter)
        print(f"{a.refilter}: {before} -> {after} records")
        return
    if not a.xml:
        ap.error("xml is required unless --refilter is used")
    recs = build(a.xml, a.top25, set(a.ids or []))
    for p in a.extra:
        with open(p, encoding="utf-8") as f:
            recs += [json.loads(l) for l in f if l.strip()]
    with open(a.out, "w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(recs)} records written ({sum(1 for r in recs if r['bad'])} with code) -> {a.out}")


if __name__ == "__main__":
    main()
