"""JSON ve Markdown rapor yazici."""
import json
import os

_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def sort_findings(findings):
    return sorted(findings, key=lambda f: (_SEV.get(f.severity, 4), -f.confidence))


def write_json(findings, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump([x.to_dict() for x in sort_findings(findings)], f, ensure_ascii=False, indent=2)


def write_markdown(findings, meta, path):
    L = ["# zdscan raporu", "",
         f"- model: `{meta.get('model')}` | taranan fonksiyon: {meta.get('scanned')}/{meta.get('total')} "
         f"| bulgu: {len(findings)} | sure: {meta.get('seconds')} sn | RAG: {meta.get('rag')}",
         f"- uydurma diye atilan bulgu: {meta.get('dropped')} | bozuk JSON: {meta.get('bad_json')} "
         f"| LLM hatasi: {meta.get('errors')}", ""]
    for f in sort_findings(findings):
        L += [f"## [{f.severity.upper()}] {f.cwe} - {f.title}",
              f"`{os.path.basename(f.file)}:{f.line}` fonksiyon `{f.function}` (guven {f.confidence:.2f}, "
              f"dogrulandi: {f.verified})", "", "```", f.evidence, "```",
              f"**Saldirgan yolu:** {f.attacker_path}", "", f"**Aciklama:** {f.explanation}", ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
