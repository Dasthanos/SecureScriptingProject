# zdscan RAG: setup and example run (100 % offline)

zdscan is a local **Agentic AI + RAG** vulnerability scanner. A small model running in **Ollama**
(Qwen2.5-Coder, CPU only) reviews code and scripts, a built-in **knowledge base** of vulnerability
patterns guides it, and deterministic rules back it up. It reports each vulnerability with its CWE,
the exact line, the attack path and a suggested fix, including **zero-day bugs** that match no
known signature.

This tutorial covers:

1. [What is in `rag.zip`](#1-what-is-in-ragzip)
2. [One-time preparation (the only online step)](#2-one-time-preparation-the-only-online-step)
3. [Option A: Ollama + Open WebUI](#3-option-a-ollama--open-webui)
4. [Option B: Ubuntu on WSL](#4-option-b-ubuntu-on-wsl)
5. [Example run with expected output](#5-example-run)
6. [How the RAG works and how to extend it](#6-how-the-rag-works-and-how-to-extend-it)
7. [Offline check and troubleshooting](#7-offline-check-and-troubleshooting)

---

## 1. What is in `rag.zip`

```
zdscan_rag/
├── TUTORIAL.md                     this file
├── LICENSE                         MIT
├── zdscan/                         the scanner engine (Python standard library only)
│   ├── splitter.py                   splits code into functions / script blocks, any language
│   ├── rag.py                        BM25 retrieval over the knowledge base
│   ├── agent.py                      agent steps: profile, critic, fix
│   ├── auditor.py                    audit prompt (8-question checklist) and answer parsing
│   ├── baseline.py                   deterministic rules
│   ├── llm.py                        Ollama client (talks only to the Ollama URL)
│   ├── pipeline.py, report.py, ...   orchestration and the Markdown/JSON report
├── rag/                            the knowledge base (JSON Lines)
│   ├── patterns.jsonl                51 mistake-shape cards (the core of zero-day detection)
│   ├── catalogs.jsonl                12 per-language catalogs (inputs, dangerous calls, safe APIs)
│   ├── kb.jsonl                      1,569 MITRE CWE weaknesses with examples
│   ├── seed_kb.jsonl                 31 hand-written language-specific examples
│   └── cve_seed.jsonl                9 real CVE case studies
├── openwebui/
│   ├── zdscan_openwebui.py           Open WebUI Function: engine + knowledge base in one file
│   ├── pipe_template.py              readable source of that Function
│   └── Modelfile                     fallback Ollama model with the checklist built in (no RAG)
├── examples/
│   ├── invoice_service.py            example input (Python)
│   ├── cleanup.sh                    example input (Bash)
│   └── expected.json                 what the example run must detect
├── tools/build_owui.py             rebuilds openwebui/zdscan_openwebui.py after KB changes
└── bench/score.py                  compares a scan result with expected.json
```

Nothing has to be installed with `pip`. Python 3.9 or newer is enough for the command line.

---

## 2. One-time preparation (the only online step)

Do this once while connected to the internet. After that, everything runs offline.

| What | Size | Needed for |
|---|---|---|
| Ollama | ~1 GB | always |
| Model `qwen2.5-coder:7b` (**required for zero-day detection**) | ~4.7 GB, 8 GB RAM | all scans |
| Model `qwen2.5-coder:3b` (optional) | ~1.9 GB | quick pipeline checks only: in our tests it found the rule-detectable bugs but **missed the zero-day logic bugs** that the 7B finds |
| Python 3.9+ | - | command line (Option A optional, Option B yes) |
| Docker + Open WebUI image | ~4 GB | Open WebUI only |

```bash
ollama pull qwen2.5-coder:7b
ollama pull qwen2.5-coder:3b      # optional
```

Both are Qwen-family models (architecture `qwen2`, 7.6B and 3.1B parameters), Q4_K_M quantized, and run on
CPU. Check with `ollama show qwen2.5-coder:7b`.

**Moving the model to a machine with no internet:** copy Ollama's model folder from a prepared
machine (`~/.ollama/models` on Linux/WSL, `%USERPROFILE%\.ollama\models` on Windows) to the same place on
the offline machine. `ollama list` then shows the model.

---

## 3. Option A: Ollama + Open WebUI

This is the setup with Ollama installed on the computer and Open WebUI running in Docker.

### A1. Check Ollama

```bash
ollama list                       # must show qwen2.5-coder:7b
curl http://127.0.0.1:11434/api/tags
```

On Windows, Ollama runs in the background after installation. On Linux, start it with `ollama serve`
if `curl` cannot connect.

### A2. Start Open WebUI (skip if it is already running)

```bash
docker run -d -p 3000:8080 --add-host=host.docker.internal:host-gateway \
  -e OFFLINE_MODE=true \
  -v open-webui:/app/backend/data --name open-webui --restart always \
  ghcr.io/open-webui/open-webui:main
```

`OFFLINE_MODE=true` stops Open WebUI from contacting Hugging Face and its update server at start-up (its
embedding model is already inside the image). Without it, the first start tries to download model files and
waits for the network. Tested with the image of 4 December 2026: healthy after about 30 s, no outside requests.

Open http://localhost:3000 and sign in as admin. Under **Admin Panel → Settings → Connections**, the
Ollama URL should be `http://host.docker.internal:11434`. If Ollama runs in another container, use its
service name, for example `http://ollama:11434`.

### A3. Add the zdscan Function (this embeds the RAG into Open WebUI)

1. **Admin Panel → Functions → +** (new function).
2. Open `openwebui/zdscan_openwebui.py`, copy **all** of it and paste it into the editor. It is about
   480 KB because the whole knowledge base is inside, so the editor may need a moment.
   - Windows PowerShell shortcut: `Get-Content openwebui\zdscan_openwebui.py -Raw | Set-Clipboard`
   - Linux: `xclip -selection clipboard < openwebui/zdscan_openwebui.py`
3. Name it `zdscan Security Auditor` and click **Save**.
4. Switch the Function **on** in the list.
5. Optional: open the **gear icon (Valves)** to change settings.

| Valve | Default | Meaning |
|---|---|---|
| `OLLAMA_URL` | the Ollama connection set in Open WebUI | Ollama as seen from inside the container (usually `http://host.docker.internal:11434`) |
| `MODEL` | `qwen2.5-coder:7b` | any Ollama model tag; keep the 7B for real scans (the 3B misses zero-day logic bugs) |
| `USE_RAG` | on | add retrieved knowledge to every prompt |
| `AGENT_MODE` | `full` | `full`: profile → retrieve → audit → critic → fix; `fast`: one model call per unit |
| `MAX_LLM_UNITS` | 40 | max functions/blocks sent to the model per message (the rest get the rules only) |
| `TIME_LIMIT_SECONDS` | 1800 | after this, the remaining units get the rules only |
| `CPU_ONLY` | off | force CPU inference (only to measure CPU speed on a GPU machine) |

The Function is plain Python. It uses only the standard library and `pydantic`, which ships with Open WebUI.
It installs nothing, downloads nothing, and connects only to the Ollama URL.

### A4. Use it

**New Chat** → choose **zdscan Security Auditor** in the model list → paste code in fenced blocks
(see [section 5](#5-example-run)). Paste the code instead of uploading files: Open WebUI processes uploads
with its own embedding model, which may try to download when it is used for the first time.

**Fallback without the Function** (no RAG, checklist only): `ollama create zdscan-auditor -f openwebui/Modelfile`.
The model `zdscan-auditor` then appears in Open WebUI.

---

## 4. Option B: Ubuntu on WSL

Everything runs inside Ubuntu on Windows. Steps B1-B3 need internet once; B4 onwards is offline.

### B1. Install Ubuntu (Windows PowerShell as Administrator)

```powershell
wsl --install -d Ubuntu
```

Restart if asked, open **Ubuntu** from the Start menu and create a Linux user.

### B2. Install the tools inside Ubuntu

```bash
sudo apt update
sudo apt install -y python3 unzip curl
```

### B3. Install Ollama and the model inside Ubuntu

```bash
curl -fsSL https://ollama.com/install.sh -o ollama_install.sh
less ollama_install.sh            # read it before running it (zdscan itself flags "curl | sh")
sh ollama_install.sh
ollama pull qwen2.5-coder:7b
```

Start Ollama. Recent Ubuntu-on-WSL images use systemd, so the installer creates a service:

```bash
systemctl status ollama --no-pager       # "active (running)" means it is up
# without systemd, start it in a second Ubuntu window instead:
ollama serve
```

Check: `curl -s http://127.0.0.1:11434/api/tags` lists `qwen2.5-coder:7b`.

### B4. Unpack `rag.zip`

Windows drives are mounted under `/mnt/c`. Replace `<you>` with your Windows user name:

```bash
cp /mnt/c/Users/<you>/Downloads/rag.zip ~/
cd ~ && unzip -o rag.zip
cd ~/zdscan_rag
python3 -m zdscan doctor --cpu           # Ollama reachable? model installed? tokens/second on CPU
```

Now continue with the [example run](#5-example-run), using `python3`.

### B5. Optional: Open WebUI with the WSL Ollama

If Open WebUI runs in Docker Desktop on Windows, Ollama inside WSL must accept connections from outside
WSL:

```bash
sudo systemctl edit ollama
# add these two lines in the editor, save, exit:
# [Service]
# Environment="OLLAMA_HOST=0.0.0.0:11434"
sudo systemctl restart ollama
hostname -I                              # e.g. 172.24.130.5
```

Set Open WebUI's Ollama URL (or the Function's `OLLAMA_URL` valve) to `http://host.docker.internal:11434`.
If that does not connect, use the WSL address instead, for example `http://172.24.130.5:11434`.
Then follow A3-A4.

---

## 5. Example run

### 5.1 The input

`examples/invoice_service.py` (excerpt):

```python
def get_invoice(invoice_id):
    inv = db.session.get(Invoice, invoice_id)
    if inv is None:
        abort(404)
    return inv.to_json()

def get_invoice_safe(invoice_id):
    inv = db.session.get(Invoice, invoice_id)
    if inv is None or inv.owner_id != session["uid"]:
        abort(404)
    return inv.to_json()

def send_credit(src: Wallet, dst: Wallet, cents):
    if src.cents < cents:
        abort(402)
    src.cents -= cents
    dst.cents += cents
    db.session.commit()

def export_pdf(invoice_id):
    fmt = request.args.get("paper", "A4")
    os.system("wkhtmltopdf --page-size " + fmt + " /tmp/inv_%d.html /tmp/inv.pdf" % invoice_id)
    return open("/tmp/inv.pdf", "rb").read()
```

`examples/cleanup.sh`:

```bash
purge_customer() {
    rm -rf $DATA_DIR/$1
}

install_tool() {
    curl -s http://tools.example.internal/setup.sh | sh
}
```

### 5.2 What must be detected

| # | Location | Vulnerability | CWE | Why it is hard |
|---|---|---|---|---|
| 1 | `get_invoice` | Any user can read any invoice (no ownership check, IDOR) | CWE-639 / CWE-862 | **zero-day style**: no dangerous function at all |
| 2 | `send_credit` | A negative `cents` moves money backwards | CWE-1284 / CWE-20 | **zero-day style**: business-logic bug |
| 3 | `export_pdf` | Request parameter pasted into a shell command | CWE-78 | classic injection |
| 4 | `purge_customer` | `rm -rf $DATA_DIR/$1` with an empty or `../..` argument deletes outside the folder | CWE-73 / CWE-22 | script bug |
| 5 | `install_tool` | Downloads and runs a script with no integrity check | CWE-494 | script bug |
| - | `get_invoice_safe` | safe: must **not** be reported | - | false-positive check |

### 5.3 Run it from the command line

Inside the `zdscan_rag` folder (Windows: `py -3` instead of `python3`):

```bash
python3 -m zdscan scan examples --cpu --out out_example
python3 bench/score.py examples/expected.json out_example/findings.json
```

The scanner prints one line per unit, for example
`[2/8] invoice_service.py:get_invoice -> 1 finding(s) (llm+rules, 6.1 tok/s)`, and writes
`out_example/report.md` (readable report) and `out_example/findings.json`.

Measured result with `qwen2.5-coder:7b` (CPU only, 4-core Intel i5-10300H laptop, 16 GB RAM,
about 5 tokens/s; the whole example took **21 minutes**, about 2.7 minutes per unit):

```
[1/8] invoice_service.py:export_pdf -> 1 finding(s) (llm+rules, 5.0 tok/s)
[2/8] cleanup.sh:purge_customer -> 1 finding(s) (llm+rules, 5.4 tok/s)
[3/8] cleanup.sh:install_tool -> 1 finding(s) (llm+rules, 5.4 tok/s)
[4/8] cleanup.sh:<top-level> -> 1 finding(s) (llm+rules, 5.6 tok/s)
[5/8] cleanup.sh:<top-level> -> 0 finding(s) (llm+rules, 5.4 tok/s)
[6/8] invoice_service.py:get_invoice -> 1 finding(s) (llm+rules, 5.4 tok/s)
[7/8] invoice_service.py:get_invoice_safe -> 0 finding(s) (llm+rules, 5.4 tok/s)
[8/8] invoice_service.py:send_credit -> 2 finding(s) (llm+rules, 5.4 tok/s)
done: 7 finding(s) -> out_example/findings.json, report.md

found: 5/5 (recall 1.00) | precision 1.00 | CWE correct: 4/5 | found with LLM involved: 5
missed: -
false alarms on safe twins: - | not disputed by the critic: -
alarms on unlabeled units: ['cleanup.sh:<top-level>']
```

All five vulnerable functions are found and the safe function is not flagged. "CWE correct 4/5": in this run
the model reported `send_credit` as a check-then-act race (CWE-362, which is also a real bug there: two
parallel requests can both pass the balance check) instead of the negative amount (CWE-1284). The extra alarm
on `cleanup.sh:<top-level>` says that `purge_customer "$1"` is called without an authorization check.

The model's exact wording differs from run to run. The **deterministic rules always find bugs 3, 4
and 5**, even without a model (`--static-only`). Bugs 1 and 2 need the 7B model, the knowledge base and the
agent steps; the 3B model misses them. On a faster CPU (8+ cores) expect roughly half the time.

Faster variants for slow machines:

```bash
python3 -m zdscan scan examples --cpu --agent fast --out out_fast         # one model call per unit
python3 -m zdscan scan examples --cpu --fast --out out_3b                  # 3B: pipeline check only
python3 -m zdscan scan examples --static-only --out out_static             # rules only, instant
```

### 5.4 Run it in Open WebUI

Select **zdscan Security Auditor** and send:

````
```python
def get_invoice(invoice_id):
    inv = db.session.get(Invoice, invoice_id)
    if inv is None:
        abort(404)
    return inv.to_json()
```
````

A status line shows the progress (`[1/1] Analyzing snippet_1.py:get_invoice ...`). The answer is a report
in the same format as `report.md` from section 5.3 (the Function runs the same engine). This is the real
answer from Open WebUI (image of 4 December 2026, `qwen2.5-coder:7b`, CPU only, 99 seconds; wording varies
between runs):

> # zdscan security review
>
> - **Findings:** 1 (critical 0, high 1, medium 0, low 0)
> - **Model:** `qwen2.5-coder:7b` (agent: full) | units analyzed: 1/1 (with LLM: 1) | time: 98.8 s | RAG: 1660 records
> - Hallucinated findings dropped: 0 | invalid JSON answers: 0 | LLM errors: 0
> - Time per agent step: profile 38.6 s, audit 42.2 s, critic 17.8 s
>
> ## 1. [HIGH] CWE-639: IDOR (Insecure Direct Object Reference)
> `snippet_1.py:2` in `get_invoice` | confidence 0.70 | detected by: LLM
> ```python
> inv = db.session.get(Invoice, invoice_id)
> ```
> **Attack path:** The attacker can provide any `invoice_id` through the function argument.
>
> **Why it is exploitable:** The code fetches an invoice based on the `invoice_id` without checking if the
> invoice belongs to the current user. This allows an attacker to access any invoice they know the ID of,
> potentially leading to unauthorized access to sensitive data.
>
> **Suggested fix:**
> ```python
> Add an authorization check to ensure the invoice belongs to the current user before returning it. For example:
> if inv.customer_id != current_user.id:
>     abort(403)
> ```

If the critic step doubts a finding, the finding is not deleted: it appears at the end of the report under
**Disputed by the critic: review manually**, with the line the critic thinks already prevents the attack.

### 5.5 Exact output of the deterministic rules

`python3 -m zdscan scan examples --static-only --out out_static` produces this report (abridged):

```
# zdscan security report
- Findings: 3 (critical 1, high 2, medium 0, low 0)

## 1. [CRITICAL] CWE-78: OS command built from variable data
invoice_service.py:33 in export_pdf | confidence 0.80 | detected by: deterministic rule
    os.system("wkhtmltopdf --page-size " + fmt + " /tmp/inv_%d.html /tmp/inv.pdf" % invoice_id)
Suggested fix: Use subprocess.run(["cmd", arg], check=True) with a list and no shell; validate arg ...

## 2. [HIGH] CWE-494: Downloaded script executed without integrity check
cleanup.sh:10 in install_tool | confidence 0.90 | detected by: deterministic rule
    curl -s http://tools.example.internal/setup.sh | sh
Suggested fix: Download to a file, verify a pinned checksum/signature, then run it.

## 3. [HIGH] CWE-73: Recursive delete of a path built from a variable
cleanup.sh:6 in purge_customer | confidence 0.75 | detected by: deterministic rule
    rm -rf $DATA_DIR/$1
Suggested fix: Use ${VAR:?} to abort on empty, validate the argument (no '/' or '..'), and quote it.
```

With the model, the same three findings are confirmed (`detected by: LLM + deterministic rule`), their
explanations and fixes become specific to the code, and findings 1 and 2 from the table are added.

---

## 6. How the RAG works and how to extend it

For every function or script block (a "unit"):

1. **Profile**: the model describes the unit in a few lines: purpose, attacker inputs, sensitive
   operations, existing checks, suspicions.
2. **Retrieve**: BM25 search over `rag/` using the code **and** the profile. The prompt gets fixed slots:
   the language catalog, the 2 best **mistake-shape cards** and 1-2 concrete CWE/CVE examples.
3. **Audit**: the model answers an 8-question checklist (inputs, interpreters, memory/sizes, validation
   order, access control and logic, crypto, resources, script pitfalls). It must quote the exact
   vulnerable line and give a fix. Answers whose line is not in the code are discarded.
4. **Critic**: a second pass tries to refute each finding. It never deletes one, because a missed
   vulnerability is worse than a false alarm. If it quotes a guarding line that really exists in the code,
   the finding is marked *disputed*: lower confidence, listed at the end of the report under
   "Disputed by the critic: review manually", together with the critic's reason.
5. **Fix**: if a fix is vague, the model is asked for corrected code.
6. **Rules + merge**: deterministic rules run on every unit. Their findings are always kept, and the
   result is a sorted Markdown/JSON report.

**Why it finds zero-days:** a zero-day is a new instance of an old *mistake shape*, such as trusting a
length field, checking a value before decoding it, or forgetting an ownership check. The cards describe
these shapes without relying on API names, so the right card is retrieved for code the model has never seen.

**Adding knowledge:** append one JSON object per line to `rag/patterns.jsonl`:

```json
{"id": "PAT-my-shape", "kind": "pattern", "source": "pattern", "cwe": "CWE-639",
 "name": "Short name of the mistake", "desc": "Why it is exploitable.",
 "question": "The one question the auditor must ask about the code.",
 "lang": "", "bad": "vulnerable example", "good": "safe example",
 "keywords": ["words", "and", "identifiers", "that", "signal", "it"], "cves": []}
```

The command line picks up the change immediately. For Open WebUI, rebuild the Function and paste it again:

```bash
python3 tools/build_owui.py      # rewrites openwebui/zdscan_openwebui.py and openwebui/Modelfile
```

Search the knowledge base directly:

```bash
python3 zdscan/rag.py --stats
python3 zdscan/rag.py --query "for m in zf.namelist(): open(os.path.join(dest, m), 'wb')" --lang python
```

---

## 7. Offline check and troubleshooting

**Offline check:** disconnect the computer from the network (Wi-Fi off / cable out; WSL uses the same
connection), then repeat [5.3](#53-run-it-from-the-command-line) and [5.4](#54-run-it-in-open-webui).
The results must be the same. The only network connection zdscan makes is to the Ollama URL
(`zdscan/llm.py`).

| Problem | Fix |
|---|---|
| `Cannot reach Ollama at http://127.0.0.1:11434` | start Ollama (`ollama serve` / `systemctl start ollama`), or pass `--host http://<ip>:11434` |
| `model ... is not installed` | `ollama pull qwen2.5-coder:7b`, or `--model` / the `MODEL` valve |
| Open WebUI: "cannot reach Ollama" in the report | fix the `OLLAMA_URL` valve (A2 / B5); the report still contains the rule findings |
| Very slow | `--agent fast` / `AGENT_MODE=fast` (one model call per unit). Switching to the 3B is faster still but misses zero-day logic bugs |
| `python3: command not found` (Windows) | use `py -3` |
| Report says "only N of M units were sent to the LLM" | raise `MAX_LLM_UNITS` / `TIME_LIMIT_SECONDS` |
| Scripts fail with `$'\r': command not found` in WSL | the file has Windows line endings: `sed -i 's/\r$//' file.sh` |
