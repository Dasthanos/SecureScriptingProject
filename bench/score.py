"""Precision / recall of a scan against a truth file.

    python bench/score.py bench/truth.json out/findings.json
    python bench/score.py bench/zeroday/truth.json out/findings.json --json

Truth "cwe" may be one id or a list of accepted ids. Units are matched by (file name, function).
Precision only counts flags on labeled functions (vulnerable or safe twin); alarms on unlabeled
units (top-level code, helpers) are reported separately.
"""
import json
import os
import sys


def score(truth, found):
    key = lambda d: (os.path.basename(d["file"]), d["function"])
    vuln = {key(v): set(v["cwe"] if isinstance(v["cwe"], list) else [v["cwe"]]) for v in truth["vulnerable"]}
    safe = {key(v) for v in truth["safe"]}
    flagged, by_llm, undisputed = {}, set(), set()
    for f in found:
        flagged.setdefault(key(f), set()).add(f["cwe"])
        if "llm" in f.get("detector", "llm"):
            by_llm.add(key(f))
        if not f.get("disputed"):
            undisputed.add(key(f))
    tp = set(vuln) & set(flagged)
    fn = set(vuln) - set(flagged)
    fp_safe = set(flagged) & safe
    unlabeled = set(flagged) - set(vuln) - safe
    cwe_ok = sum(1 for k in tp if vuln[k] & flagged[k])
    labeled_flags = len(tp) + len(fp_safe)
    return {
        "vulnerable": len(vuln), "safe": len(safe),
        "found": len(tp), "recall": round(len(tp) / len(vuln), 3) if vuln else 0.0,
        "precision": round(len(tp) / labeled_flags, 3) if labeled_flags else 0.0,
        "cwe_correct": cwe_ok, "found_by_llm": len(tp & by_llm),
        "false_alarms_on_safe": sorted(k[1] for k in fp_safe),
        "false_alarms_undisputed": sorted(k[1] for k in fp_safe & undisputed),
        "missed": sorted(k[1] for k in fn),
        "alarms_on_unlabeled": sorted(f"{k[0]}:{k[1]}" for k in unlabeled),
    }


def main(argv):
    truth = json.load(open(argv[0], encoding="utf-8"))
    found = json.load(open(argv[1], encoding="utf-8"))
    s = score(truth, found)
    if "--json" in argv:
        print(json.dumps(s, indent=2))
        return
    print(f"found: {s['found']}/{s['vulnerable']} (recall {s['recall']:.2f}) | precision {s['precision']:.2f} | "
          f"CWE correct: {s['cwe_correct']}/{s['found']} | found with LLM involved: {s['found_by_llm']}")
    print("missed:", s["missed"] or "-")
    print("false alarms on safe twins:", s["false_alarms_on_safe"] or "-",
          "| not disputed by the critic:", s["false_alarms_undisputed"] or "-")
    if s["alarms_on_unlabeled"]:
        print("alarms on unlabeled units:", s["alarms_on_unlabeled"])


if __name__ == "__main__":
    main(sys.argv[1:])
