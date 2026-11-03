"""Fonksiyon bolucu + risk siralayici (Kisi 2). Saf Python, harici kutuphane yok.

Siralama sadece SIRAYI belirler; hicbir fonksiyon elenmez.
"""
import os
import re
from .schema import Candidate

EXT_LANG = {".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
            ".java": "java", ".js": "javascript", ".mjs": "javascript", ".ts": "javascript",
            ".php": "php", ".go": "go", ".rs": "rust", ".cs": "csharp", ".py": "python"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "out", "build", "dist"}
KEYWORDS = {"if", "for", "while", "switch", "catch", "else", "do", "try", "synchronized",
            "foreach", "elseif", "using", "lock", "fixed", "with", "return", "sizeof", "defined"}
MAX_FILE_BYTES = 1_500_000
CHUNK_LINES = 60


def detect_lang(path):
    return EXT_LANG.get(os.path.splitext(path)[1].lower())


def iter_files(root):
    if os.path.isfile(root):
        if detect_lang(root):
            yield root
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            p = os.path.join(d, f)
            if detect_lang(p) and os.path.getsize(p) <= MAX_FILE_BYTES:
                yield p


# ---------------------------------------------------------------- maskeleme
def mask(src, lang):
    """Yorum ve string icerigini bosluga cevirir (uzunluk ve satir sonlari korunur)."""
    out = list(src)
    n = len(src)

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
        if c == "#" and lang in ("python", "php"):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        if lang != "python" and c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
            continue
        if lang != "python" and c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
            continue
        if c in "\"'`":
            multiline = c == "`"
            j = i + 1
            while j < n and src[j] != c and (src[j] != "\n" or multiline):
                j += 2 if src[j] == "\\" else 1
            if j < n and src[j] == c:
                blank(i + 1, j)
                i = j + 1
            else:
                i += 1          # kapanmayan tirnak (Rust lifetime vb.) -> yoksay
            continue
        i += 1
    return "".join(out)


# ---------------------------------------------------------------- suslu parantezli diller
_GENERIC = re.compile(
    r"([A-Za-z_$~][\w$~]*(?:(?:::|\.)[A-Za-z_$~][\w$~]*)*)\s*\([^{};]*\)\s*"
    r"(?:(?:const|noexcept|override|final|volatile|throws\s+[\w.,\s]+|->\s*[\w<>:&*\s]+"
    r"|:\s*[\w\\?<>|&\s\[\]]+)\s*)*$", re.S)
_ARROW = re.compile(r"([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*$", re.S)
_GO = re.compile(r"\bfunc\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(")
_RUST = re.compile(r"\bfn\s+([A-Za-z_]\w*)")


def header_name(h, lang):
    h = h.strip()[-600:]
    if not h:
        return None
    if lang == "go":
        m = _GO.search(h)
        return m.group(1) if m else None
    if lang == "rust":
        m = _RUST.search(h)
        return m.group(1) if m else None
    if re.search(r"\bnew\s+[\w.<>]+\s*\([^)]*\)\s*$", h):      # anonim sinif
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


def split_source(src, lang):
    """-> [(isim, baslangic_satiri, bitis_satiri)]; fonksiyon bulunmazsa 60 satirlik parcalar."""
    spans = split_python(src) if lang == "python" else split_braces(src, lang)
    if not spans and src.strip():
        total = src.count("\n") + 1
        spans = [(f"<chunk@{a}>", a, min(a + CHUNK_LINES - 1, total))
                 for a in range(1, total + 1, CHUNK_LINES)]
    return spans


# ---------------------------------------------------------------- risk siralama
SINKS = [
    ("strcpy", r"\b(strcpy|strcat|wcscpy|stpcpy)\s*\(", 5),
    ("gets", r"\bgets\s*\(", 6),
    ("sprintf", r"\b(sprintf|vsprintf)\s*\(", 4),
    ("memcpy", r"\b(memcpy|memmove|strncpy|strncat|fread|recv|recvfrom)\s*\(", 3),
    ("format string", r"\b(printf|syslog)\s*\(\s*[A-Za-z_]\w*\s*\)|\bfprintf\s*\([^,]+,\s*[A-Za-z_]\w*\s*\)", 5),
    ("malloc", r"\b(malloc|calloc|realloc)\s*\([^)]*\*", 3),
    ("free", r"\bfree\s*\(", 2),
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
    ("requests.get", r"\b(requests\.(get|post)|urlopen|urllib\.request)\b", 3),
    ("weak crypto", r"\bhashlib\.(md5|sha1)\b|\bmd5\s*\(|\bsha1\s*\(|\brandom\.(randint|random)\b|\brand\s*\(", 2),
    ("password", r"(?i)\b(password|passwd|secret|api_?key|token)\w*\s*=\s*[\"'][^\"']{3,}", 3),
    ("access", r"\baccess\s*\(", 2),
    ("xml parser", r"DocumentBuilderFactory|SAXParserFactory|XMLReader|etree\.parse", 2),
    ("upload", r"move_uploaded_file|\$_FILES", 3),
]
SOURCES = [
    ("argv", r"\b(argv|sys\.argv)\b"), ("getenv", r"\bgetenv\s*\("),
    ("recv", r"\b(recv|recvfrom|fgets|scanf|stdin)\b"), ("input", r"\binput\s*\("),
    ("request", r"\brequest\.(args|form|data|json|GET|POST|cookies|files|values)\b"),
    ("$_GET", r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b"),
    ("req.query", r"\breq\.(query|body|params)\b"),
    ("getParameter", r"\bgetParameter\s*\(|\bgetHeader\s*\("),
]
_SINKS = [(t, re.compile(r), w) for t, r, w in SINKS]
_SOURCES = [(t, re.compile(r)) for t, r in SOURCES]


def rank(code):
    """-> (puan, etiketler)"""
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


def split_path(path):
    """Dosya/klasor -> risk puanina gore (yuksekten dusuge) siralanmis Candidate listesi."""
    cands = []
    for fp in iter_files(path):
        lang = detect_lang(fp)
        with open(fp, encoding="utf-8", errors="ignore") as f:
            src = f.read()
        lines = src.split("\n")
        for name, a, b in split_source(src, lang):
            code = "\n".join(lines[a - 1:b])
            score, tags = rank(code)
            cands.append(Candidate(file=fp, name=name, lang=lang, start=a, end=b,
                                   code=code, score=score, tags=tags))
    cands.sort(key=lambda c: -c.score)
    return cands
