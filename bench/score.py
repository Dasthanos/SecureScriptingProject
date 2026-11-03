"""python3 bench/score.py bench/truth.json out/findings.json  -> precision / recall"""
import json, os, sys

truth = json.load(open(sys.argv[1]))
found = json.load(open(sys.argv[2]))
key = lambda d: (os.path.basename(d["file"]), d["function"])
vuln = {key(v): v["cwe"] for v in truth["vulnerable"]}
safe = {key(v) for v in truth["safe"]}
flagged = {}
for f in found:
    flagged.setdefault(key(f), set()).add(f["cwe"])

tp = set(vuln) & set(flagged)
fn = set(vuln) - set(flagged)
fp = set(flagged) - set(vuln)
cwe_ok = sum(1 for k in tp if vuln[k] in flagged[k])
prec = len(tp) / len(flagged) if flagged else 0.0
rec = len(tp) / len(vuln) if vuln else 0.0
print(f"bulunan acik: {len(tp)}/{len(vuln)} (recall {rec:.2f}) | precision {prec:.2f} | CWE dogru: {cwe_ok}/{len(tp)}")
print("kacirilan:", sorted(k[1] for k in fn) or "-")
print("yanlis alarm:", sorted(k[1] for k in fp) or "-", "| guvenli fonksiyona alarm:", sorted(k[1] for k in fp if k in safe) or "-")
