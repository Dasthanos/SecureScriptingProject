#!/usr/bin/env bash
# Presentation demo: ./demo.sh  (run in the project folder). Press Enter to advance each step.
# Windows: run the same commands with `py -3` instead of `python3`, or use Git Bash.
cd "$(dirname "$0")" || exit 1
B=$'\e[1;36m'; N=$'\e[0m'
MODEL="${MODEL:-qwen2.5-coder:7b}"
step() { echo; echo "${B}=== $1 ===${N}"; echo "\$ $2"; read -r -p "[Enter]" _; eval "$2"; }

step "1) Knowledge base: records, languages, sources (CWE + seed + CVE)" \
     "python3 zdscan/rag.py --stats"
step "2) RAG query: Heartbleed-like code -> which records are retrieved?" \
     "python3 zdscan/rag.py --query 'memcpy(bp, pl, payload)' --lang c | head -6"
step "3) Unit tests (splitter, rules, RAG, Open WebUI function)" \
     "python3 -m unittest discover -s tests 2>&1 | tail -3"
step "4) Splitting + ranking: functions, top-level script code, any language (no LLM)" \
     "python3 -m zdscan scan tests/samples --dry-run; python3 -m zdscan scan tests/samples_scripts --dry-run"
step "5) Deterministic rules only (what we guarantee even without the model)" \
     "python3 -m zdscan scan tests/samples --static-only --out out_static && python3 bench/score.py bench/truth.json out_static/findings.json"

if curl -s -m 2 http://127.0.0.1:11434/api/tags >/dev/null; then
  step "6) Model check on CPU (speed)" \
       "python3 -m zdscan doctor --cpu --model $MODEL"
  step "7) Scan with RAG" \
       "python3 -m zdscan scan tests/samples --model $MODEL --out out_rag"
  step "8) Scan without RAG" \
       "python3 -m zdscan scan tests/samples --model $MODEL --out out_norag --no-rag"
  step "9) Score comparison" \
       "echo '--- RAG on ---'; python3 bench/score.py bench/truth.json out_rag/findings.json; echo '--- RAG off ---'; python3 bench/score.py bench/truth.json out_norag/findings.json"
  step "10) Report" "head -40 out_rag/report.md"
else
  echo; echo "Ollama is not running: steps 6-10 skipped (start it with: ollama serve)."
fi
