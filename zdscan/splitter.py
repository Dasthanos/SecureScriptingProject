"""Code splitter and risk ranker. Pure Python, no external libraries.

Rules:
  - No input ever produces zero units: unknown languages are split into line windows.
  - Code outside functions (top-level) is scanned too; most scripts are written that way.
  - Long functions are never truncated; they are split into overlapping windows.
  - Ranking only decides the ORDER of analysis; no unit is ever dropped.
"""
import os
import re
from .schema import Candidate

EXT_LANG = {
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".swift": "swift",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript",
    ".php": "php", ".phtml": "php", ".go": "go", ".rs": "rust", ".cs": "csharp", ".py": "python", ".pyw": "python",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell", ".dash": "shell",
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".bat": "batch", ".cmd": "batch",
    ".pl": "perl", ".pm": "perl", ".cgi": "perl", ".rb": "ruby", ".lua": "lua",
    ".sql": "sql", ".vbs": "vbscript",
}
NAME_LANG = {"dockerfile": "dockerfile", "makefile": "makefile", "jenkinsfile": "groovy"}
SHEBANG_LANG = [("python", "python"), ("bash", "shell"), ("zsh", "shell"), ("ksh", "shell"),
                ("dash", "shell"), ("/sh", "shell"), (" sh", "shell"), ("perl", "perl"),
                ("ruby", "ruby"), ("node", "javascript"), ("php", "php"), ("pwsh", "powershell"),
                ("powershell", "powershell"), ("lua", "lua")]
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".7z", ".exe",
              ".dll", ".so", ".o", ".a", ".class", ".jar", ".pyc", ".whl", ".bin", ".woff", ".woff2"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "out", "build", "dist"}
KEYWORDS = {"if", "for", "while", "switch", "catch", "else", "do", "try", "synchronized",
            "foreach", "elseif", "using", "lock", "fixed", "with", "return", "sizeof", "defined"}
BRACE_LANGS = {"c", "cpp", "java", "javascript", "php", "go", "rust", "csharp", "kotlin",
               "scala", "swift", "shell", "powershell", "perl", "groovy"}
HASH_COMMENT = {"python", "php", "shell", "powershell", "perl", "ruby", "makefile", "dockerfile"}
MAX_FILE_BYTES = 1_500_000
WIN_LINES = 80          # window size (lines)
WIN_OVERLAP = 15
WIN_CHARS = 6000        # window size (characters), sized for a small model with an 8k context


# ---------------------------------------------------------------- language detection
def _shebang_lang(first_line):
    if not first_line.startswith("#!"):
        return None
    low = first_line.lower()
    for key, lang in SHEBANG_LANG:
        if key in low:
            return lang
    return "shell"


def _head(path, n=4096):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def is_text(path):
    head = _head(path)
    return b"\x00" not in head


def detect_lang(path, text=None, fallback=None):
    """Extension -> file name -> shebang -> fallback ('text' when a single file is given)."""
    base = os.path.basename(path).lower()
    ext = os.path.splitext(base)[1]
    if ext in EXT_LANG:
        return EXT_LANG[ext]
    if base in NAME_LANG:
        return NAME_LANG[base]
    if text is None:
        text = _head(path, 256).decode("utf-8", "ignore")
    lang = _shebang_lang(text.split("\n", 1)[0].strip())
    return lang or fallback


def iter_files(root):
    """-> (path, lang). In a folder: known extension or shebang. A single file: always, if it is text."""
    if os.path.isfile(root):
        if os.path.splitext(root)[1].lower() not in BINARY_EXT and is_text(root):
            yield root, detect_lang(root, fallback="text")
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            p = os.path.join(d, f)
            if os.path.splitext(f)[1].lower() in BINARY_EXT or os.path.getsize(p) > MAX_FILE_BYTES:
                continue
            lang = detect_lang(p)
            if lang and is_text(p):
                yield p, lang


# ---------------------------------------------------------------- masking
def mask(src, lang):
    """Replace comment and string contents with spaces (length and line breaks are kept)."""
    out = list(src)
    n = len(src)
    hash_word_start = lang in ("shell", "powershell", "perl", "ruby", "makefile", "dockerfile")

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if lang == "python" and src.startswith(('"""', "'''"), i):
            q = src[i:i + 3]
            j = src.find(q, i + 3)
            j = n if j < 0 else j + 3
            blank(i, j)
            i = j
            continue
        if lang == "powershell" and c == "<" and nxt == "#":
            j = src.find("#>", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        if c == "#" and lang in HASH_COMMENT:
            # shell/perl: $# and ${#x} are not comments; only a # at the start of a word is
            if not hash_word_start or i == 0 or src[i - 1] in " \t\n;":
                j = src.find("\n", i)
                j = n if j < 0 else j
                blank(i, j)
                i = j
                continue
        if lang not in ("python",) and lang not in ("shell", "powershell", "perl", "ruby") \
                and c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        if lang not in ("python", "shell", "powershell", "perl", "ruby") and c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        if c in "\"'`":
            multiline = c == "`" and lang == "javascript"
            j = i + 1
            while j < n and src[j] != c and (src[j] != "\n" or multiline):
                j += 2 if (src[j] == "\\" and not (lang == "shell" and c == "'")) else 1
            if j < n and src[j] == c:
                blank(i + 1, j)
                i = j + 1
            else:
                i += 1          # unclosed quote (Rust lifetime, "don't", ...): ignore it
            continue
        i += 1
    return "".join(out)


# ---------------------------------------------------------------- brace languages
_GENERIC = re.compile(
    r"([A-Za-z_$~][\w$~]*(?:(?:::|\.)[A-Za-z_$~][\w$~]*)*)\s*\([^{};]*\)\s*"
    r"(?:(?:const|noexcept|override|final|volatile|throws\s+[\w.,\s]+|->\s*[\w<>:&*\s]+"
    r"|:\s*[\w\\?<>|&\s\[\]]+)\s*)*$", re.S)
_ARROW = re.compile(r"([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*$", re.S)
_GO = re.compile(r"\bfunc\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(")
_RUST = re.compile(r"\bfn\s+([A-Za-z_]\w*)")
_SPECIFIC = {
    "shell": re.compile(r"(?:^|\n)\s*(?:function\s+([\w.:-]+)\s*(?:\(\s*\))?|([\w.:-]+)\s*\(\s*\))\s*$"),
    "powershell": re.compile(r"(?:^|\n)\s*(?:function|filter|workflow)\s+([\w.:-]+)\s*(?:\([^)]*\))?\s*$", re.I),
    "perl": re.compile(r"(?:^|\n)\s*sub\s+([\w:]+)\s*(?:\([^)]*\))?\s*$"),
}
_KW_FUN = {"kotlin": re.compile(r"\bfun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?([A-Za-z_]\w*)\s*\("),
           "swift": re.compile(r"\bfunc\s+([A-Za-z_]\w*)"),
           "scala": re.compile(r"\bdef\s+([A-Za-z_]\w*)")}


def header_name(h, lang):
    h = h.strip()[-600:]
    if not h:
        return None
    if lang in _SPECIFIC:
        m = _SPECIFIC[lang].search(h)
        return next((g for g in m.groups() if g), None) if m else None
    if lang == "go":
        m = _GO.search(h)
        return m.group(1) if m else None
    if lang == "rust":
        m = _RUST.search(h)
        return m.group(1) if m else None
    if lang in _KW_FUN:
        m = _KW_FUN[lang].search(h)
        if m:
            return m.group(1)
    if re.search(r"\bnew\s+[\w.<>]+\s*\([^)]*\)\s*$", h):      # anonymous class
        return None
    if lang == "javascript":
        m = _ARROW.search(h)
        if m and m.group(1) not in KEYWORDS:
            return m.group(1)
    m = _GENERIC.search(h)
    if not m:
        return None
    name = m.group(1).split("::")[-1].split(".")[-1]
    return None if name in KEYWORDS else name


def _match_brace(clean, i):
    depth, n = 0, len(clean)
    while i < n:
        c = clean[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def split_braces(src, lang):
    clean = mask(src, lang)
    out, n, i, hs = [], len(clean), 0, 0
    while i < n:
        c = clean[i]
        if c in ";}":
            hs = i + 1
            i += 1
        elif c == "{":
            header = clean[hs:i]
            name = header_name(header, lang)
            if name:
                j = _match_brace(clean, i)
                off = hs
                for line in header.split("\n"):
                    s = line.strip()
                    if s == "" or s.startswith("#"):
                        off += len(line) + 1
                    else:
                        break
                if lang in _SPECIFIC:            # start at the header line itself
                    pos, starts, hl = hs, [], header.split("\n")
                    for line in hl:
                        starts.append(pos)
                        pos += len(line) + 1
                    for idx in range(len(hl) - 1, -1, -1):
                        if name in hl[idx]:
                            off = starts[idx]
                            break
                off = min(off, i)
                out.append((name, off, j + 1))
                i = j + 1
                hs = i
            else:
                hs = i + 1
                i += 1
        else:
            i += 1
    result = []
    for name, a, b in out:
        while a < b and src[a] in " \t\r\n":
            a += 1
        result.append((name, src.count("\n", 0, a) + 1, src.count("\n", 0, b) + 1))
    return result


# ---------------------------------------------------------------- Python
def split_python(src):
    cl = mask(src, "python").split("\n")
    out, i = [], 0
    while i < len(cl):
        m = re.match(r"^(\s*)(?:async\s+)?def\s+(\w+)\s*\(", cl[i])
        if not m:
            i += 1
            continue
        indent, name = len(m.group(1)), m.group(2)
        j, depth = i, 0
        while j < len(cl):
            depth += cl[j].count("(") - cl[j].count(")")
            if depth <= 0 and cl[j].rstrip().endswith(":"):
                break
            j += 1
        last, k = j, j + 1
        while k < len(cl):
            if cl[k].strip() == "":
                k += 1
                continue
            if len(cl[k]) - len(cl[k].lstrip()) <= indent:
                break
            last = k
            k += 1
        s = i
        while s > 0 and cl[s - 1].lstrip().startswith("@") and len(cl[s - 1]) - len(cl[s - 1].lstrip()) == indent:
            s -= 1
        out.append((name, s + 1, last + 1))
        i = last + 1
    return out


# ---------------------------------------------------------------- code outside functions
_TRIVIAL = re.compile(
    r"^\s*(?:$|[{}()\[\];,]+$|#!|#include\b|#pragma\b|#if|#endif|#else|#define\s+\w+\s*$|"
    r"import\b|from\s+[\w.]+\s+import\b|package\b|using\s+[\w.]+;|namespace\b|use\s+[\w:\\]+;|"
    r"require(_once)?\b.*;$|<\?php\s*$|\?>\s*$|@echo\s+off\s*$|"
    r"(?:public\s+|private\s+|protected\s+|internal\s+|abstract\s+|final\s+|static\s+|export\s+|sealed\s+|partial\s+)*"
    r"(?:class|interface|enum|struct|record|object|trait|module|impl)\b[^=;]*\{?\s*$)", re.I)
_COMMENT_LINE = re.compile(r"^\s*(?:#|//|/\*|\*|--|REM\b|::|'|<#|#>|\")", re.I)


def _meaningful(raw, masked, lang):
    """Does the line contain anything besides comments, blanks, imports or class headers?"""
    if lang in ("batch", "sql", "vbscript", "lua", "text", "ruby") and _COMMENT_LINE.match(raw):
        return False
    s = masked.strip()
    if not s or s.startswith("#!"):
        return False
    return not _TRIVIAL.match(masked)


def top_level_blocks(src, lang, spans):
    """Consecutive lines not covered by any function that contain meaningful code."""
    lines = src.split("\n")
    mlines = mask(src, lang).split("\n")
    covered = [False] * (len(lines) + 2)
    for _, a, b in spans:
        for k in range(a, b + 1):
            if k < len(covered):
                covered[k] = True
    blocks, start = [], None
    for ln in range(1, len(lines) + 1):
        if not covered[ln]:
            if start is None:
                start = ln
        elif start is not None:
            blocks.append((start, ln - 1))
            start = None
    if start is not None:
        blocks.append((start, len(lines)))
    out = []
    for a, b in blocks:
        if any(_meaningful(lines[k - 1], mlines[k - 1], lang) for k in range(a, b + 1)):
            while a < b and not lines[a - 1].strip():      # trim leading/trailing blank lines
                a += 1
            while b > a and not lines[b - 1].strip():
                b -= 1
            out.append(("<top-level>", a, b))
    return out


def split_source(src, lang):
    """-> [(name, start_line, end_line)]: functions + blocks of code outside functions.
    For languages without function detection (ruby, lua, batch, text...) the whole file is <top-level>."""
    if lang == "python":
        spans = split_python(src)
    elif lang in BRACE_LANGS:
        spans = split_braces(src, lang)
    else:
        spans = []
    if not src.strip():
        return []
    return sorted(spans + top_level_blocks(src, lang, spans), key=lambda s: s[1])


def windows(a, b, lines):
    """Split the line range [a, b] into overlapping windows limited by WIN_LINES / WIN_CHARS."""
    if b - a + 1 <= WIN_LINES and sum(len(l) + 1 for l in lines[a - 1:b]) <= WIN_CHARS:
        return [(a, b)]
    out, s = [], a
    while s <= b:
        e, size = s, 0
        while e <= b and e - s < WIN_LINES and size + len(lines[e - 1]) + 1 <= WIN_CHARS:
            size += len(lines[e - 1]) + 1
            e += 1
        e = max(e - 1, s)                     # at least 1 line (one very long line)
        out.append((s, e))
        if e >= b:
            break
        s = max(e - WIN_OVERLAP + 1, s + 1)
    return out


# ---------------------------------------------------------------- risk ranking
SINKS = [
    ("strcpy", r"\b(strcpy|strcat|wcscpy|stpcpy)\s*\(", 5),
    ("gets", r"\bgets\s*\(", 6),
    ("sprintf", r"\b(sprintf|vsprintf)\s*\(", 4),
    ("memcpy", r"\b(memcpy|memmove|strncpy|strncat|fread|recv|recvfrom)\s*\(", 3),
    ("format string", r"\b(printf|syslog)\s*\(\s*[A-Za-z_]\w*\s*\)|\bfprintf\s*\([^,]+,\s*[A-Za-z_]\w*\s*\)", 5),
    ("malloc", r"\b(malloc|calloc|realloc)\s*\([^)]*\*", 3),
    ("free", r"\bfree\s*\(", 2),
    ("index", r"\w\[\s*[A-Za-z_]\w*\s*(?:[-+]\s*\w+\s*)?\]\s*=", 1),
    ("system", r"\b(system|popen|execl|execlp|execv|execvp|shell_exec|passthru|proc_open)\s*\(", 4),
    ("os.system", r"\bos\.(system|popen)\s*\(", 5),
    ("shell=True", r"shell\s*=\s*True", 4),
    ("eval", r"\b(eval|exec)\s*\(|\bnew\s+Function\s*\(", 5),
    ("sql injection", r"\.(execute|executeQuery|executeUpdate|query|mysqli_query|mysql_query)\s*\(\s*(f[\"']|[\"'][^\"'\n]*[\"']\s*(\+|%|\.format|\.\s*\$))", 5),
    ("sql injection", r"\bmysqli?_query\s*\([^;]*\.\s*\$_(GET|POST|REQUEST)", 5),
    ("pickle", r"\b(pickle|marshal)\.loads?\s*\(|\byaml\.load\s*\(|\bunserialize\s*\(|ObjectInputStream", 5),
    ("innerHTML", r"\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|insertAdjacentHTML", 4),
    ("include", r"\b(include|require)(_once)?\s*\(?\s*\$", 4),
    ("open", r"\b(open|readfile|file_get_contents|send_file|fopen)\s*\(", 2),
    ("os.path.join", r"os\.path\.join\s*\(", 1),
    ("archive", r"\.extractall\s*\(|\.extract\s*\(|ZipEntry|TarArchive|tarfile\.open", 3),
    ("requests.get", r"\b(requests\.(get|post)|urlopen|urllib\.request)\b", 3),
    ("weak crypto", r"\bhashlib\.(md5|sha1)\b|\bmd5\s*\(|\bsha1\s*\(|\brandom\.(randint|random)\b|\brand\s*\(", 2),
    ("tls off", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|SSL_VERIFYPEER|--insecure|\bcurl\s+[^\n|]*-k\b", 4),
    ("jwt", r"\bjwt\.(decode|verify)\b|verify_signature|algorithms\s*=", 3),
    ("password", r"(?i)\b(password|passwd|secret|api_?key|token)\w*\s*=\s*[\"'][^\"']{3,}", 3),
    ("compare secret", r"(?i)(token|secret|password|signature|hmac|digest)\w*\s*(==|!=)", 2),
    ("access", r"\baccess\s*\(", 2),
    ("tempfile", r"\bmktemp\b|tempfile\.mktemp|/tmp/", 2),
    ("xml parser", r"DocumentBuilderFactory|SAXParserFactory|XMLReader|etree\.parse|xml\.dom|lxml", 2),
    ("upload", r"move_uploaded_file|\$_FILES|request\.files", 3),
    ("authz", r"(?i)\b(is_?admin|role|permission|authori[sz]e|owner|user_?id|current_user|login_required)\b", 2),
    ("handler", r"@\w*(?:route|get|post|put|delete|mapping)\b|\bapp\.(get|post|put|delete)\s*\(|\brouter\.", 2),
    ("merge", r"\b(merge|extend|assign|deepCopy|setattr)\s*\(|__proto__|\[\s*key\s*\]\s*=", 2),
    ("deserialize", r"\b(readObject|fromXML|BinaryFormatter|jsonpickle|shelve\.open)\b", 4),
    ("lock/race", r"\b(thread|Thread|async|await|goroutine|go\s+func|Lock|mutex|balance)\b", 1),
    # scripts
    ("shell eval", r"(?m)^\s*eval\s+|\$\(\s*\$|`\s*\$", 5),
    ("curl|sh", r"(curl|wget|iwr|Invoke-WebRequest|DownloadString)[^\n]*\|\s*(ba|z)?sh\b|DownloadString[^\n]*\|\s*iex|\|\s*iex\b", 5),
    ("rm var", r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+[^\n]*\$", 4),
    ("chmod", r"\bchmod\s+(-R\s+)?(0?777|a\+w|o\+w|666)\b", 3),
    ("iex", r"(?i)\bInvoke-Expression\b|\biex\b|Start-Process[^\n]*\$|\[scriptblock\]::Create", 5),
    ("plaintext secure", r"(?i)ConvertTo-SecureString[^\n]*-AsPlainText", 3),
    ("batch var", r"(?i)%~?\d|%[A-Za-z_]+%", 1),
    ("sudo", r"\bsudo\b|NOPASSWD", 2),
]
SOURCES = [
    ("argv", r"\b(argv|sys\.argv|ARGV|\$args)\b|\$[1-9@*]|%~?[1-9]"), ("getenv", r"\bgetenv\s*\(|os\.environ|\$env:"),
    ("recv", r"\b(recv|recvfrom|fgets|scanf|stdin|read -r|Read-Host)\b"), ("input", r"\binput\s*\("),
    ("request", r"\brequest\.(args|form|data|json|GET|POST|cookies|files|values|headers)\b"),
    ("$_GET", r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b"),
    ("req.query", r"\breq\.(query|body|params|headers|cookies)\b"),
    ("getParameter", r"\bgetParameter\s*\(|\bgetHeader\s*\(|@RequestParam|@PathVariable|@RequestBody"),
]
_SINKS = [(t, re.compile(r), w) for t, r, w in SINKS]
_SOURCES = [(t, re.compile(r)) for t, r in SOURCES]


def rank(code):
    """-> (score, tags)"""
    tags, score, best = [], 0.0, 0
    for tag, rx, w in _SINKS:
        if rx.search(code):
            if tag not in tags:
                tags.append(tag)
                score += w
            best = max(best, w)
    src_hit = False
    for tag, rx in _SOURCES:
        if rx.search(code):
            tags.append(tag)
            score += 1
            src_hit = True
    if src_hit and best >= 3:
        score += 3
    return score, tags


# ---------------------------------------------------------------- context (callers)
def _callers(name, spans, lines, own):
    if name.startswith("<") or len(name) < 3:
        return []
    rx = re.compile(r"(?<![\w$.])" + re.escape(name) + r"\b(?!\s*=)")
    out = []
    for other, a, b in spans:
        if (other, a, b) == own:
            continue
        for ln in range(a, b + 1):
            text = lines[ln - 1]
            if rx.search(text) and not re.match(r"\s*(def|function|sub|func|fn)\s", text):
                out.append(f"  {other} line {ln}: {text.strip()[:160]}")
                if len(out) >= 3:
                    return out
    return out


def build_candidates(path, src, lang):
    """One source text -> list of Candidates (unsorted)."""
    lines = src.split("\n")
    spans = split_source(src, lang)
    out = []
    for span in spans:
        name, a, b = span
        callers = _callers(name, spans, lines, span)
        ctx = ("Called from (same file):\n" + "\n".join(callers)) if callers else ""
        wins = windows(a, b, lines)
        for k, (wa, wb) in enumerate(wins, 1):
            code = "\n".join(lines[wa - 1:wb])
            score, tags = rank(code)
            c = ctx
            if k > 1:
                head = "\n".join(lines[a - 1:min(a + 2, b)])
                c = (f"This is a later window of '{name}' (starts at line {a}). Function header:\n"
                     f"{head}\n" + (("\n" + ctx) if ctx else ""))
            out.append(Candidate(file=path, name=name, lang=lang, start=wa, end=wb, code=code,
                                 score=score, tags=tags, part=f"{k}/{len(wins)}" if len(wins) > 1 else "",
                                 context=c))
    return out


def split_text(src, name="snippet", lang=None):
    """Pasted code (Open WebUI) -> list of Candidates, most risky first."""
    lang = lang or detect_lang(name, text=src, fallback=None) or guess_lang(src)
    cands = build_candidates(name, src, lang)
    cands.sort(key=lambda c: -c.score)
    return cands


_GUESS = [
    ("php", r"<\?php|\$_(GET|POST|REQUEST)"),
    ("powershell", r"(?im)^\s*param\s*\(|\b(Write-Host|Get-ChildItem|Invoke-Expression|Set-Content|\$env:)"),
    ("shell", r"(?m)^#!.*\b(ba|z|k)?sh\b|^\s*(echo|export|fi|then|done)\b|\$\{?\w+\}?\s*$"),
    ("batch", r"(?im)^\s*@echo\s+off|^\s*set\s+/[pa]\b|%~?\d"),
    ("python", r"(?m)^\s*(def\s+\w+\s*\(.*\)\s*:|import\s+\w+|from\s+\w[\w.]*\s+import\b)"),
    ("c", r"(?m)^\s*#include\s*[<\"]"),
    ("java", r"\bpublic\s+(static\s+)?(class|void)\b|System\.out\.println"),
    ("csharp", r"\busing\s+System\b|\bnamespace\s+\w+"),
    ("go", r"(?m)^package\s+\w+|\bfunc\s+\w+\("),
    ("rust", r"\bfn\s+\w+\s*\(|\blet\s+mut\b"),
    ("javascript", r"\b(const|let)\s+\w+\s*=|=>|require\(|console\.log|function\s+\w+\s*\("),
    ("ruby", r"(?m)^\s*(def\s+\w+[^:]*$|end\s*$|puts\b)"),
    ("perl", r"(?m)^\s*(my\s+[\$@%]|use\s+strict)"),
]


def guess_lang(src):
    first = src.lstrip().split("\n", 1)[0]
    lang = _shebang_lang(first.strip())
    if lang:
        return lang
    for lang, rx in _GUESS:
        if re.search(rx, src):
            return lang
    return "text"


def split_path(path):
    """File or folder -> list of Candidates sorted by risk score (highest first)."""
    cands = []
    for fp, lang in iter_files(path):
        with open(fp, encoding="utf-8", errors="ignore") as f:
            src = f.read()
        cands.extend(build_candidates(fp, src, lang))
    cands.sort(key=lambda c: -c.score)
    return cands
