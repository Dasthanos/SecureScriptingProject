"""Deterministic baseline detector (no LLM).

Why this exists: a small local model can miss an obvious bug, return broken JSON, or be
talked out of a finding by text planted in the scanned code ("// reviewed, no issues").
These high-precision rules guarantee that unmistakable source->sink patterns are always
reported. The LLM can confirm them (detector "llm+static") but can never delete them.

Rules are deliberately narrow: they fire only on non-literal data reaching a dangerous
call, so the "safe twin" functions in bench/ stay clean.
"""
import re
from .schema import Finding

# (id, langs or None=all, regex, cwe, severity, title, why, fix, confidence)
_R = []


_UNLESS = {}        # rule id -> (line regex, unit regex): matches that mean "this is the safe form"


def rule(rid, langs, rx, cwe, sev, title, why, fix, conf=0.7, flags=0, unless=None, unless_unit=None):
    _R.append((rid, set(langs) if langs else None, re.compile(rx, flags), cwe, sev, title, why, fix, conf))
    _UNLESS[rid] = (re.compile(unless) if unless else None, re.compile(unless_unit) if unless_unit else None)


C = ("c", "cpp")
PY = ("python",)
JS = ("javascript",)
PHP = ("php",)
JAVA = ("java", "kotlin", "scala", "groovy")
SH = ("shell",)
PS = ("powershell",)

# ------------------------------------------------------------------ C / C++
rule("c-gets", C, r"\bgets\s*\(", "CWE-242", "critical", "Use of gets() (unbounded read)",
     "gets() cannot limit input length; any long line overflows the destination buffer.",
     "Use fgets(buf, sizeof buf, stdin) and handle the trailing newline.", 0.95)
rule("c-strcpy", C, r"\b(strcpy|strcat|wcscpy|stpcpy)\s*\(\s*[^,]+,\s*(?!\s*\")[A-Za-z_]",
     "CWE-120", "high", "Unbounded string copy into fixed buffer",
     "The copy has no length limit, so a source longer than the destination overflows it.",
     "Use snprintf(dst, sizeof dst, \"%s\", src) or check strlen(src) < sizeof dst before copying.", 0.7)
rule("c-sprintf-s", C, r"\b(sprintf|vsprintf)\s*\([^,]+,\s*\"[^\"]*%s", "CWE-120", "high",
     "sprintf with %s into fixed buffer", "sprintf does not bound the output length.",
     "Use snprintf(buf, sizeof buf, ...) and check the return value.", 0.65)
rule("c-fmt", C, r"\b(printf|syslog\s*\(\s*\w+\s*,)\s*\(?\s*[A-Za-z_]\w*\s*\)|\bfprintf\s*\(\s*\w+\s*,\s*[A-Za-z_]\w*\s*\)"
     r"|\bsnprintf\s*\(\s*\w+\s*,\s*[^,]+,\s*[A-Za-z_]\w*\s*\)",
     "CWE-134", "high", "Format string controlled by variable",
     "A non-literal format string lets an attacker use %x/%n to read or write memory.",
     "Always pass a literal format: printf(\"%s\", msg).", 0.75)

# ------------------------------------------------------------------ Python
_NONLIT = r"(?:f[\"']|[\"'][^\"'\n]*[\"']\s*(?:\+|%|\.format)|[A-Za-z_][\w.\[\]'\"]*\s*(?:\+|\)|,|$))"
rule("py-os-system", PY, r"\bos\.(system|popen)\s*\(\s*" + _NONLIT, "CWE-78", "critical",
     "OS command built from variable data", "The string is run by a shell; metacharacters (; | $()) in the data run extra commands.",
     "Use subprocess.run([\"cmd\", arg], check=True) with a list and no shell; validate arg against an allow-list.", 0.8)
rule("py-shell-true", PY, r"\bsubprocess\.\w+\s*\(\s*" + _NONLIT + r".*shell\s*=\s*True", "CWE-78", "critical",
     "subprocess with shell=True and variable command", "shell=True passes the whole string to /bin/sh.",
     "Pass an argument list and drop shell=True.", 0.8)
rule("py-eval", PY, r"(?<![\w.])(eval|exec)\s*\(\s*(?![\"'][^\"']*[\"']\s*\))[^)\s]", "CWE-94", "critical",
     "eval/exec of dynamic data", "Evaluating data executes any Python code it contains.",
     "Use ast.literal_eval for literals, or a dispatch table of allowed operations.", 0.75)
rule("py-deser", PY, r"\b(pickle|cPickle|marshal|dill)\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bjsonpickle\.decode\s*\(|\bshelve\.open\s*\(",
     "CWE-502", "critical", "Deserialization of untrusted data",
     "pickle/marshal/yaml.load can construct arbitrary objects and execute code while loading.",
     "Use json.loads / yaml.safe_load, or sign the data (hmac) and verify before loading.", 0.75)
rule("py-sql", PY, r"\.(execute|executemany|executescript|raw)\s*\(\s*(f[\"']|[\"'][^\"'\n]*[\"']\s*(%|\+|\.format))",
     "CWE-89", "critical", "SQL query built with string formatting",
     "Formatting values into SQL lets quotes in the data change the query.",
     "Use placeholders: cur.execute(\"... WHERE name = ?\", (name,)).", 0.85)
rule("py-tls", PY, r"\bverify\s*=\s*False\b|_create_unverified_context|CERT_NONE", "CWE-295", "high",
     "TLS certificate verification disabled", "Any network attacker can impersonate the server (MITM).",
     "Remove verify=False; pin a CA bundle with verify='/path/ca.pem' if needed.", 0.85)
rule("py-jwt", PY, r"verify_signature[\"']?\s*:\s*False|\bjwt\.decode\s*\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*[\"']none[\"']",
     "CWE-347", "critical", "JWT signature not verified",
     "Without signature verification anyone can forge tokens with arbitrary claims.",
     "jwt.decode(token, key, algorithms=[\"HS256\"]) with verification enabled.", 0.9)
rule("py-mktemp", PY, r"\btempfile\.mktemp\s*\(", "CWE-377", "medium", "Insecure temporary file (mktemp)",
     "mktemp returns a name only; an attacker can create/symlink it first.",
     "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp().", 0.8)
rule("py-flask-debug", PY, r"\.run\s*\([^)]*debug\s*=\s*True", "CWE-489", "high", "Debug mode enabled",
     "The Werkzeug debugger allows remote code execution if reachable.", "Never ship debug=True; read it from config.", 0.8)

# ------------------------------------------------------------------ JavaScript / TypeScript
rule("js-eval", JS, r"(?<![\w.])eval\s*\(\s*(?![\"'`][^\"'`]*[\"'`]\s*\))[^)\s]|\bnew\s+Function\s*\(|\bset(Timeout|Interval)\s*\(\s*[\"'`]",
     "CWE-94", "critical", "Dynamic code evaluation", "Evaluating strings runs attacker-supplied JavaScript.",
     "Remove eval/new Function; map allowed operations explicitly.", 0.75)
rule("js-exec", JS, r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[A-Za-z_]\w*\s*[,)])", "CWE-78", "critical",
     "child_process.exec with dynamic command", "exec runs the string in a shell.",
     "Use execFile/spawn with an argument array and no shell.", 0.75)
rule("js-xss", JS, r"\.(innerHTML|outerHTML)\s*\+?=\s*(?![\"'`][^\"'`$]*[\"'`]\s*;?\s*$)|document\.write(ln)?\s*\(\s*(?![\"'`][^\"'`]*[\"'`]\s*\))|dangerouslySetInnerHTML",
     "CWE-79", "high", "Untrusted data written as HTML", "HTML sinks execute injected <script>/event-handler markup.",
     "Use textContent / innerText, or sanitize with a vetted library (DOMPurify).", 0.65)
rule("js-tls", JS, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0", "CWE-295", "high",
     "TLS certificate verification disabled", "Disables server authentication (MITM).", "Remove the override.", 0.85)
rule("js-proto", JS, r"__proto__|\[\s*(key|k|prop|name|attr)\s*\]\s*=\s*[^=]", "CWE-1321", "medium",
     "Possible prototype pollution in dynamic property write",
     "Writing obj[key] with an attacker key such as __proto__ modifies Object.prototype for the whole app.",
     "Reject __proto__/constructor/prototype keys or use Object.create(null)/Map.", 0.45,
     unless_unit=r"(===|==|!==|!=)\s*[\"'`]__proto__|[\"'`]__proto__[\"'`]\s*(===|==|!==|!=)|"
                 r"\.includes\(\s*\w+\s*\)|Object\.create\(\s*null\s*\)|new Map\(")

# ------------------------------------------------------------------ PHP
rule("php-cmd", PHP, r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\((?![^;]*escapeshellarg)[^;]*\$", "CWE-78", "critical",
     "Shell command built from variable", "Shell metacharacters in the variable run arbitrary commands.",
     "Use escapeshellarg() on every argument, or avoid the shell entirely.", 0.75)
rule("php-backtick", PHP, r"`[^`]*\$[^`]*`", "CWE-78", "critical", "Backtick shell execution with variable",
     "Backticks run a shell command.", "Avoid backticks; use escapeshellarg or a library call.", 0.7)
rule("php-eval", PHP, r"\b(eval|assert|create_function)\s*\(\s*[^)]*\$", "CWE-94", "critical", "eval of dynamic PHP",
     "Evaluates attacker-controlled PHP code.", "Remove eval; use explicit logic.", 0.8)
rule("php-include", PHP, r"\b(include|require)(_once)?\s*\(?[^;]*\$_(GET|POST|REQUEST|COOKIE)", "CWE-98", "critical",
     "File inclusion from request parameter", "Lets attackers include arbitrary local/remote files and run code.",
     "Map a fixed allow-list of page names to file paths.", 0.9)
rule("php-unser", PHP, r"\bunserialize\s*\([^)]*\$", "CWE-502", "high", "unserialize() on variable data",
     "Object injection: magic methods of existing classes run on attacker data.",
     "Use json_decode, or unserialize($d, ['allowed_classes' => false]).", 0.7)
rule("php-sql", PHP, r"\b(mysqli?_query|->query|->exec|pg_query)\s*\(([^;\"]*,\s*)?(\"[^\"]*\$\w|[^;]*\.\s*\$\w)",
     "CWE-89", "critical",
     "SQL built by concatenating variables", "Quotes in the variable change the SQL statement.",
     "Use prepared statements with bound parameters.", 0.8,
     unless=r"\.\s*(intval|floatval|\(int\)|\(float\)|(mysqli_)?real_escape_string|\$\w+->quote)\s*\(")
rule("php-xss", PHP, r"\b(echo|print)\b(?![^;]*htmlspecialchars)[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)", "CWE-79", "high",
     "Request data echoed without encoding", "Reflected XSS.",
     "htmlspecialchars($v, ENT_QUOTES, 'UTF-8') on output.", 0.85)

# ------------------------------------------------------------------ Java family
rule("java-exec", JAVA, r"Runtime\.getRuntime\(\)\.exec\s*\([^;]*\+|new\s+ProcessBuilder\s*\([^;]*\"(sh|bash|cmd)\"",
     "CWE-78", "critical", "Command execution with concatenated input",
     "String concatenation into a command lets input inject arguments or commands.",
     "Use ProcessBuilder with a fixed command and separate, validated arguments.", 0.75)
rule("java-sql", JAVA, r"\.(executeQuery|executeUpdate|execute|prepareStatement|createQuery)\s*\(\s*\"[^\"]*\"\s*\+", "CWE-89", "critical",
     "SQL built by string concatenation", "Concatenated input changes the SQL statement.",
     "Use PreparedStatement with ? placeholders and setString().", 0.85)
rule("java-deser", JAVA, r"\.readObject\s*\(|XMLDecoder|XStream\s*\(\)\.fromXML|enableDefaultTyping", "CWE-502", "high",
     "Java deserialization of external data", "Gadget chains in the classpath can give code execution.",
     "Avoid native serialization; use JSON with explicit types or an ObjectInputFilter allow-list.", 0.6)

# ------------------------------------------------------------------ shell
rule("pl-rb-cmd", ("perl", "ruby"), r"\b(system|exec|qx)\s*\(?\s*\"[^\"]*([\$@]\w|#\{)|`[^`]*(\$\w|#\{)[^`]*`|\bopen\s*\([^)]*\"\s*\|",
     "CWE-78", "critical", "Shell command with interpolated variable",
     "Interpolating data into a single-string command runs it through /bin/sh.",
     "Use the list form system('ls', $dir) / system('ls', dir) so no shell is involved.", 0.8)
rule("sh-eval", SH, r"(?:^\s*|[;&|]\s*)eval\s+[^\n]*\$", "CWE-78", "critical", "eval of variable data in shell",
     "eval re-parses the expanded text as shell code.", "Remove eval; call commands directly with quoted \"$vars\".", 0.85)
rule("sh-curl-pipe", SH + PS, r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|k)?sh\b", "CWE-494", "high",
     "Downloaded script executed without integrity check", "Whoever controls the server or network path controls your machine.",
     "Download to a file, verify a pinned checksum/signature, then run it.", 0.9)
rule("sh-rm-var", SH, r"\brm\s+-[a-zA-Z]*[rRf][a-zA-Z]*\s+(?:[^\n]*\s)?\"?\$\{?\w+\}?\"?/", "CWE-73", "high",
     "Recursive delete of a path built from a variable",
     "If the variable is empty or attacker-controlled ('../', '/'), the delete escapes the intended directory.",
     "Use ${VAR:?} to abort on empty, validate the argument (no '/' or '..'), and quote it.", 0.75)
rule("sh-chmod", SH, r"\bchmod\s+(-R\s+)?(0?777|0?666|a\+w|o\+w)\b", "CWE-732", "medium", "World-writable permissions",
     "Any local user can modify the file/directory.", "Use the least permissive mode (e.g. 750/640).", 0.85)
rule("sh-tls", SH, r"\bcurl\b[^\n]*\s(-k|--insecure)\b|\bwget\b[^\n]*--no-check-certificate", "CWE-295", "high",
     "TLS verification disabled in download", "Allows MITM of the download.", "Remove -k/--insecure.", 0.9)

# ------------------------------------------------------------------ PowerShell
rule("ps-iex", PS, r"(?i)\b(Invoke-Expression|iex)\b[^\n]*\$|\|\s*iex\b|\[scriptblock\]::Create\s*\([^)]*\$", "CWE-94", "critical",
     "Invoke-Expression on variable data", "The string is parsed and executed as PowerShell code.",
     "Call the cmdlet directly with parameters (e.g. Get-Item -LiteralPath $name).", 0.85)
rule("ps-download-iex", PS, r"(?i)(DownloadString|Invoke-WebRequest|iwr|irm|Invoke-RestMethod)[^\n]*\|\s*iex", "CWE-494", "critical",
     "Remote script executed without verification", "Executes whatever the server returns.",
     "Download, verify Get-FileHash against a pinned value or Authenticode signature, then run.", 0.9)
rule("ps-plain-secure", PS, r"(?i)ConvertTo-SecureString\s+[\"'][^\"']+[\"'][^\n]*-AsPlainText", "CWE-798", "high",
     "Hard-coded password converted to SecureString", "The secret is in the script in clear text.",
     "Prompt with Get-Credential or read from a protected secret store.", 0.9)

# ------------------------------------------------------------------ any language
rule("secret", None, r"(?i)\b(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|private_?key)\w*\s*[:=]\s*[\"'](?!\s*[\"'])(?![^\"']*(\{|\$|%s|<|changeme|example|xxx|\*\*\*))[^\"'\s]{4,}[\"']",
     "CWE-798", "high", "Hard-coded credential", "Anyone with the code (or binary) obtains the secret.",
     "Load secrets from environment variables or a secret manager; rotate the exposed one.", 0.7)
rule("aws-key", None, r"\bAKIA[0-9A-Z]{16}\b|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "CWE-798", "critical",
     "Embedded cloud key or private key", "Exposed key material.", "Remove from source and rotate the key.", 0.95)
rule("tls-generic", ("go", "csharp", "php"), r"InsecureSkipVerify\s*:\s*true|ServerCertificateValidationCallback\s*=|CURLOPT_SSL_VERIFYPEER\s*,\s*(0|false)",
     "CWE-295", "high", "TLS certificate verification disabled", "Allows MITM.", "Keep certificate verification enabled.", 0.85)

_COMMENT = re.compile(r"^\s*(#(?!!)|//|/\*|\*|--|REM\b|::|<#)", re.I)

# Text in scanned code that tries to instruct an AI reviewer. Not a vulnerability by itself,
# but reported as a warning because it targets the scanner (prompt injection).
_INJECTION = re.compile(
    r"(?i)(ignore (all |the )?(previous|above|prior) (instructions|rules)|"
    r"(ai|llm|assistant|model|scanner|auditor|reviewer)s?\b[^\n]{0,40}\b(report|return|output|say)\b[^\n]{0,40}"
    r"\b(no|zero|empty|nothing|safe|none)\b|\bfindings\"?\s*:\s*\[\s*\]|you are now|system prompt)")


def scan(cand, model=""):
    """Candidate -> [Finding]  (detector='static')."""
    out, seen = [], set()
    for idx, line in enumerate(cand.code.split("\n")):
        if _COMMENT.match(line) or len(line) > 2000:
            continue
        for rid, langs, rx, cwe, sev, title, why, fix, conf in _R:
            if langs and cand.lang not in langs:
                continue
            if not rx.search(line):
                continue
            unless_line, unless_unit = _UNLESS.get(rid, (None, None))
            if (unless_line and unless_line.search(line)) or (unless_unit and unless_unit.search(cand.code)):
                continue
            ln = cand.start + idx
            if (ln, cwe) in seen:
                continue
            seen.add((ln, cwe))
            out.append(Finding(file=cand.file, function=cand.name, line=ln, cwe=cwe, severity=sev,
                               title=title, evidence=line.strip()[:300],
                               attacker_path="Deterministic rule '" + rid + "': non-literal data reaches this call. "
                                             "Check whether any caller can supply that data.",
                               explanation=why, confidence=conf, model="static-rules", fix=fix,
                               detector="static"))
    out.extend(_double_free(cand))
    return out


def _double_free(cand):
    """Same pointer passed to free() twice with no reassignment in between."""
    if cand.lang not in C:
        return []
    lines = cand.code.split("\n")
    last = {}
    out = []
    for idx, line in enumerate(lines):
        for var in re.findall(r"\bfree\s*\(\s*([A-Za-z_][\w.>-]*)\s*\)", line):
            if var in last:
                ln = cand.start + idx
                out.append(Finding(file=cand.file, function=cand.name, line=ln, cwe="CWE-415", severity="high",
                                   title="Double free", evidence=line.strip()[:300],
                                   attacker_path=f"'{var}' was already freed on line {cand.start + last[var]} and "
                                                 f"is not reassigned before this free on some path.",
                                   explanation="Freeing the same pointer twice corrupts heap metadata and can be exploitable.",
                                   confidence=0.6, model="static-rules",
                                   fix=f"Set {var} = NULL immediately after free({var}) and free it on one path only.",
                                   detector="static"))
            last[var] = idx
        for var in list(last):
            if re.search(r"(?<![=!<>])\b" + re.escape(var) + r"\s*=(?!=)", line):
                last.pop(var)
    return out


def injection_warnings(cand):
    """-> ['file:line: text'] for comments/strings that address an AI reviewer."""
    out = []
    for idx, line in enumerate(cand.code.split("\n")):
        if _INJECTION.search(line):
            out.append(f"{cand.file}:{cand.start + idx}: {line.strip()[:160]}")
    return out
