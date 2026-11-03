#!/usr/bin/env bash
# Hoca demosu: ./demo.sh   (proje klasorunde calistir). Her adimda Enter ile ilerler.
cd "$(dirname "$0")" || exit 1
B=$'\e[1;36m'; N=$'\e[0m'
step() { echo; echo "${B}=== $1 ===${N}"; echo "\$ $2"; read -r -p "[Enter]" _; eval "$2"; }

[ -f rag/kb.jsonl ] || echo "UYARI: rag/kb.jsonl yok. Once: python3 tools/build_kb.py ~/Downloads/cwec_latest.xml.zip --out rag/kb.jsonl"

step "1) Bilgi tabani: kayit sayisi, diller, kaynaklar (CWE + seed + CVE)" \
     "python3 zdscan/rag.py --stats"
step "2) Ham bir kayit" \
     "head -n 2 rag/kb.jsonl | cut -c1-600"
step "3) RAG sorgusu: Heartbleed benzeri kod -> hangi kayitlar geliyor?" \
     "python3 zdscan/rag.py --query 'memcpy(bp, pl, payload)' --lang c | head -6"
step "4) Retrieval dogruluk testi (hit@3)" \
     "python3 tests/test_rag.py 2>&1 | grep -E 'hit@3|OK|FAIL'"
step "5) Fonksiyonlara bolme + risk siralamasi (LLM yok)" \
     "python3 -m zdscan scan tests/samples --dry-run"

if curl -s -m 2 http://127.0.0.1:11434/api/tags >/dev/null; then
  step "6) Model kontrolu (hiz, GPU'ya sigma)" \
       "python3 -m zdscan doctor --model qwen2.5-coder:3b"
  step "7) Tarama: RAG ACIK" \
       "python3 -m zdscan scan tests/samples --out out_rag"
  step "8) Tarama: RAG KAPALI" \
       "python3 -m zdscan scan tests/samples --out out_norag --no-rag"
  step "9) Skor karsilastirmasi" \
       "echo '--- RAG acik ---'; python3 bench/score.py bench/truth.json out_rag/findings.json; echo '--- RAG kapali ---'; python3 bench/score.py bench/truth.json out_norag/findings.json"
  step "10) Rapor" "head -40 out_rag/report.md"
else
  echo; echo "Ollama calismiyor: 6-10. adimlar atlandi (ollama serve &)."
fi
