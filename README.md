# zdscan: Offline Agentic AI + RAG Vulnerability Scanner

**Group 4**

| # | Member | Course | Main contribution |
|---|---|---|---|
| 1 | Zeynep Yamaç | Secure Coding | First version of zdscan: local-LLM scanner pipeline, function splitter and risk ranking, BM25 RAG with the MITRE CWE knowledge base and CVE case studies, benchmark and demo |
| 2 | Dafina Peci | Secure Coding | Extended the scanner: script-language support, deterministic rules, prompt-injection protection, fix suggestions, Open WebUI Function, mistake-shape knowledge cards, agent steps (profile, critic, fix), zero-day benchmark |
| 3 | Dastan Talantbekov | Scripting Languages | Finishing touches: `rag.zip` packaging, tutorial, README, MIT license, submission checks |

zdscan inspects code and scripts, detects security vulnerabilities (including **zero-day bugs that match
no known signature**), explains the risk and suggests a secure fix. It runs **100 % offline on CPU** with a
small local model in **Ollama** and plugs into **Open WebUI**. A 7B model with a security checklist finds
the bugs; the **knowledge base** makes the diagnosis (CWE, fix) right and the **agent workflow** separates
likely real findings from doubtful ones (see [Evaluation](#evaluation)).

| | |
|---|---|
| Model | `qwen2.5-coder:7b` (Qwen family, 7.6B parameters, Q4_K_M quantized, CPU only). The 3B variant runs the pipeline faster but misses the zero-day logic bugs. |
| Runtime | Ollama (+ Open WebUI in Docker), or Ubuntu on WSL; Python 3.9+ standard library only |
| Network | none at run time; the only connection is to the local Ollama URL |
| Languages scanned | Python, JavaScript/TypeScript, PHP, Java, C/C++, C#, Go, Rust, Kotlin, Bash, PowerShell, Batch, Perl, Ruby, Lua, others as plain text |

---

## Start here (for grading)

1. **[`rag.zip`](rag.zip)** is the graded deliverable: the complete RAG system plus `TUTORIAL.md`.
2. The tutorial is also readable directly on GitHub: **[docs/TUTORIAL.md](docs/TUTORIAL.md)**. It covers:
   - setup with **Ollama + Open WebUI** (section 3),
   - setup on **Ubuntu WSL** (section 4),
   - a full **example run**: input code, commands, expected detections and fixes (section 5).

Quick start (Ollama already running):

```bash
ollama pull qwen2.5-coder:7b
unzip rag.zip && cd zdscan_rag
python3 -m zdscan scan examples --cpu --out out_example        # Windows: py -3 -m zdscan ...
python3 bench/score.py examples/expected.json out_example/findings.json
```

In Open WebUI, paste `openwebui/zdscan_openwebui.py` into **Admin Panel → Functions → +**, enable it,
then choose **zdscan Security Auditor** as the model and paste code into the chat (tutorial A3).

---

## Repository structure

```
Secure-Scripting-Project/
├── README.md               this file
├── LICENSE                 MIT license
├── rag.zip                 ★ DELIVERABLE: RAG system + TUTORIAL.md (built by tools/build_rag_zip.py)
├── docs/
│   └── TUTORIAL.md         the tutorial inside rag.zip (setup with Ollama / Open WebUI / WSL + example run)
├── zdscan/                 scanner engine
│   ├── splitter.py           splits files into functions, script blocks and windows (any language)
│   ├── rag.py                BM25 retrieval with fixed slots (catalog + pattern cards + examples)
│   ├── agent.py              agent steps: profile, critic, fix
│   ├── auditor.py            audit prompt (8-question checklist), answer parsing, merging
│   ├── baseline.py           deterministic high-precision rules
│   ├── llm.py                Ollama client (the only network code)
│   └── pipeline.py, report.py, schema.py, __main__.py
├── rag/                    knowledge base (JSON Lines)
│   ├── patterns.jsonl        51 mistake-shape cards
│   ├── catalogs.jsonl        12 per-language catalogs
│   ├── kb.jsonl              1,569 MITRE CWE entries with examples
│   └── seed_kb.jsonl, cve_seed.jsonl
├── openwebui/
│   ├── zdscan_openwebui.py   Open WebUI Function (generated: engine + knowledge base in one file)
│   ├── pipe_template.py      its readable source
│   └── Modelfile             fallback Ollama model (generated)
├── examples/               tutorial input code + expected detections
├── bench/
│   ├── zeroday/              23 novel bugs + 19 safe twins in 8 languages, with truth.json
│   ├── truth.json            8 textbook cases (inputs in tests/samples)
│   ├── score.py              precision / recall
│   └── run_bench.py          compares rules-only / model / model+RAG / full agent
├── tests/                  unit tests and a fake Ollama server (run fully offline)
├── tools/                  build_rag_zip.py, build_owui.py, check_submission.py, seed_patterns.py, build_kb.py, ...
└── demo.sh                 step-by-step presentation demo
```

---

## How it works

```
code ─► split ─► rank ─► for each function / script block:
          1 profile   the model describes inputs, sensitive operations, existing checks
          2 retrieve  knowledge base: language catalog + 2 mistake-shape cards + CWE/CVE examples
          3 audit     8-question checklist, exact evidence line and a fix are required
          4 critic    tries to refute each finding; never deletes one, marks it "disputed" if it
                      can quote a real guard line (listed separately for manual review)
          5 fix       asks for corrected code when the fix is vague
        + deterministic rules (always kept) ─► merged, sorted Markdown / JSON report
```

Zero-day bugs are new instances of old **mistake shapes**: trusting a length field, validating before
decoding, a missing ownership check, a check-then-act race. The knowledge base describes these shapes
independently of API names, so retrieval finds the right guidance even for code the model has never seen.
Code under review is fenced as data (prompt-injection resistant), hallucinated findings are dropped, and the
scan falls back to the rules if Ollama is unavailable. Details: [TUTORIAL section 6](docs/TUTORIAL.md#6-how-the-rag-works-and-how-to-extend-it).

## Evaluation

```bash
python bench/run_bench.py --cpu                    # zero-day benchmark, 4 configurations
python bench/run_bench.py --bench textbook --cpu   # classic textbook cases
```

Measured on 4 December 2026 with `qwen2.5-coder:7b`, CPU only (4-core Intel i5-10300H laptop, 16 GB RAM).
The zero-day benchmark has 23 vulnerable functions and 19 safe twins (same code with the bug fixed) in 8 languages:

| Config | Found | Recall | Precision | CWE correct | Found with LLM | False alarms on safe (not disputed) | Time (s) |
|---|---|---|---|---|---|---|---|
| static | 1/23 | 0.04 | 1.00 | 1/1 | 0 | 0 (0) | 0.0 |
| fast-norag | 19/23 | 0.83 | 0.59 | 10/19 | 18 | 13 (13) | 2791.0 |
| fast-rag | 18/23 | 0.78 | 0.64 | 16/18 | 17 | 10 (10) | 3908.3 |
| full-rag | 19/23 | 0.83 | 0.54 | 18/19 | 19 | 16 (6) | 7351.9 |

`static` = rules only; `fast-norag` = one model call per function, no knowledge base; `fast-rag` = one call
with retrieval; `full-rag` = the full agent (default). "False alarms on safe" counts safe twins that got any
finding; the number in brackets counts those the critic did not mark as disputed.

What the numbers show:
- The fixed rules find almost none of these bugs (1/23): they are logic, access-control, crypto and memory
  bugs with no dangerous function. The model with the 8-question checklist finds 19/23 (83 %).
- The knowledge base mainly makes the diagnosis right: the correct CWE goes from 10/19 without RAG to
  16/18 with RAG and 18/19 with the full agent.
- The critic step cuts the undisputed false alarms on safe twins from 13 to 6; the other 10 are still shown,
  in a separate "review manually" section. A 7B model still over-reports on fixed code, so the report is a
  triage list for a reviewer, not a verdict.
- The full agent missed `copy_label` (C off-by-one), `load_entries` (C size overflow), `is_support_agent`
  (role from a cookie) and `verify_webhook`; each of these was found by at least one other configuration.

Tutorial example (`examples/`, section 5 of the tutorial): 5/5 found, precision 1.00, no alarm on the safe
function, 21 minutes for 8 units.

### Second machine: Apple M3 with `qwen2.5-coder:3b` (Dastan Talantbekov)

Measured on 6 December 2026 on a MacBook Air with an **Apple M3** (8-core CPU: 4 performance + 4 efficiency),
**16 GB** unified memory and macOS 15.6. Inference ran on the M3 GPU (Metal) with Ollama 0.40.14.
Model: **`qwen2.5-coder:3b`** (3.1B parameters, Q4_K_M), the only model used. Same code and commands as above,
without `--cpu`:

```bash
python3 -m unittest discover -s tests                                   # 51 tests: OK
python3 bench/run_bench.py --model qwen2.5-coder:3b                     # zero-day benchmark
python3 bench/run_bench.py --bench textbook --model qwen2.5-coder:3b    # textbook cases
```

Zero-day benchmark (23 vulnerable functions, 19 safe twins):

| Config | Found | Recall | Precision | CWE correct | Found with LLM | False alarms on safe (not disputed) | Time (s) |
|---|---|---|---|---|---|---|---|
| static | 1/23 | 0.04 | 1.00 | 1/1 | 0 | 0 (0) | 0.0 |
| fast-norag | 1/23 | 0.04 | 1.00 | 1/1 | 0 | 0 (0) | 124.0 |
| fast-rag | 1/23 | 0.04 | 1.00 | 1/1 | 0 | 0 (0) | 235.5 |
| full-rag | 1/23 | 0.04 | 0.50 | 1/1 | 0 | 1 (1) | 628.3 |

Textbook cases (8 vulnerable, 4 safe):

| Config | Found | Recall | Precision | CWE correct | Found with LLM | False alarms on safe (not disputed) | Time (s) |
|---|---|---|---|---|---|---|---|
| static | 6/8 | 0.75 | 1.00 | 6/6 | 0 | 0 (0) | 0.0 |
| fast-norag | 6/8 | 0.75 | 1.00 | 6/6 | 0 | 0 (0) | 35.2 |
| fast-rag | 6/8 | 0.75 | 1.00 | 6/6 | 0 | 0 (0) | 63.9 |
| full-rag | 6/8 | 0.75 | 1.00 | 6/6 | 1 | 0 (0) | 137.0 |

What this shows:
- The pipeline runs end to end on Apple Silicon with no changes. On the M3 GPU it is fast: the full agent
  needs about 10 minutes for the zero-day benchmark, against about 2 hours on the 4-core CPU with 7B.
- The 3B model is **not enough** for this prompt. For almost every unit it answered `{"findings":[]}`
  (about 6 output tokens, no errors and no broken JSON), so nearly everything that was found comes from the
  deterministic rules. This confirms the choice of `qwen2.5-coder:7b` as the default model. On a machine like
  this one, 7B is the model to use.

## Development

```bash
python -m unittest discover -s tests         # 40+ offline tests, no model needed
python tools/build_owui.py                   # after changing zdscan/ or rag/: rebuild the Open WebUI Function
python tools/build_rag_zip.py                # rebuild rag.zip
python tools/check_submission.py             # before submitting: placeholders filled, rag.zip current, tests pass
```

---

## License

This project is released under the **MIT License**; see [LICENSE](LICENSE).
Copyright (c) 2026 Group 4: Zeynep Yamaç, Dafina Peci, Dastan Talantbekov.

Third-party content: `rag/kb.jsonl` contains descriptions and examples from the MITRE **CWE** list
(© The MITRE Corporation, used under the CWE Terms of Use). CVE identifiers refer to the public CVE list.
The Qwen2.5-Coder model is not part of this repository; it is downloaded by Ollama under its own license.
