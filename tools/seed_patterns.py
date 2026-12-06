"""Mistake-shape cards + per-language catalogs -> rag/patterns.jsonl, rag/catalogs.jsonl

Why: zero-days are new instances of old mistake SHAPES (trusting a length field, checking before
decoding, a missing ownership check...). Each card describes one shape independent of any API
name, asks the auditor one targeted question, and shows a short vulnerable / safe example.
The examples are generic illustrations written by the team; keep them different from the code
in bench/zeroday so that benchmark is not tuned on its own answers.

    python tools/seed_patterns.py
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def P(pid, cwe, name, desc, question, lang, bad, good, kw, cves=()):
    return dict(id=f"PAT-{pid}", kind="pattern", source="pattern", cwe=cwe, name=name, desc=desc,
                question=question, lang=lang, bad=bad.strip("\n"), good=good.strip("\n"),
                keywords=list(kw), cves=list(cves))


PATTERNS = [
# ------------------------------------------------------------------ memory / sizes
P("length-field", "CWE-130", "Length field from input trusted",
  "A size/length/count read from the input (packet header, file header, argument) drives a copy, read or "
  "allocation without being checked against BOTH the bytes actually received and the destination size.",
  "Is any length or count that comes from the input compared with the real data size AND the destination capacity before use?",
  "c", """
uint16_t n = (hdr[2] << 8) | hdr[3];      /* attacker chooses n */
memcpy(reply, hdr + 4, n);                /* reads/writes past the buffers */""", """
if (n > rec_len - 4 || n > sizeof reply) return -1;
memcpy(reply, hdr + 4, n);""",
  ["length", "len", "size", "count", "header", "payload", "packet", "record", "ntohs", "ntohl", "n2s", "memcpy",
   "read", "field", "bytes", "trusted length", "out-of-bounds read", "buffer"], ["CVE-2014-0160"]),
P("index", "CWE-129", "Array index from input not fully validated",
  "An index/offset/slot taken from input is used to read or write an array after an incomplete check: "
  "only the upper bound is tested on a signed type (negative indexes pass), or the bound is off by one.",
  "For every array access with a variable index: can the index be negative or equal to the length?",
  "c", """
int idx = atoi(arg);
if (idx < MAX_SLOTS) slots[idx] = value;   /* idx = -5 writes before the array */""", """
long idx = strtol(arg, NULL, 10);
if (idx >= 0 && idx < MAX_SLOTS) slots[idx] = value;""",
  ["index", "idx", "offset", "position", "slot", "table", "array", "atoi", "strtol", "negative", "signed",
   "bounds", "out-of-bounds write", "lookup", "[i]"]),
P("size-overflow", "CWE-190", "Integer overflow in size computation",
  "count * size or a + b computed in a fixed-width integer wraps around, so the allocation or the check "
  "uses a small number while the later loop/copy uses the large one.",
  "Can any arithmetic that feeds an allocation, bound check or loop limit overflow or wrap for attacker values?",
  "c", """
uint32_t total = n_items * sizeof(struct item);   /* wraps for big n_items */
struct item *v = malloc(total);
for (uint32_t i = 0; i < n_items; i++) v[i] = read_item();""", """
if (n_items > SIZE_MAX / sizeof(struct item)) return NULL;
struct item *v = calloc(n_items, sizeof *v);""",
  ["malloc", "calloc", "realloc", "alloc", "count", "nmemb", "multiply", "*", "size_t", "uint32_t", "overflow",
   "wrap", "wraparound", "integer overflow", "total", "allocation", "multiplyExact"]),
P("truncation", "CWE-197", "Truncation or sign change between check and use",
  "A value is checked as one integer type and used as another (64->16 bit, signed->unsigned, long->int). "
  "The check passes on the original value but the converted value is different.",
  "Is a value checked in one integer type and then cast, assigned or passed as a narrower or differently-signed type?",
  "c", """
int len = get_len(pkt);          /* may be negative */
if (len > BUF_MAX) return;       /* -1 passes the signed check */
memcpy(buf, src, len);           /* -1 becomes SIZE_MAX */""", """
size_t len = get_len(pkt);
if (len > BUF_MAX) return;
memcpy(buf, src, len);""",
  ["short", "uint16_t", "int", "size_t", "cast", "truncation", "sign", "signed", "unsigned", "conversion",
   "narrowing", "(int)", "(short)", "negative length"]),
P("off-by-one", "CWE-193", "Off-by-one in loop bound or terminator",
  "A loop uses <= instead of <, forgets the NUL terminator, or copies n bytes into an n-byte buffer and then "
  "writes the terminator at index n.",
  "Does any loop or copy touch index == size, or leave a string without its terminator?",
  "c", """
for (i = 0; i <= cap; i++) out[i] = in[i];     /* writes out[cap] */
strncpy(name, src, sizeof name);               /* may leave no NUL */""", """
for (i = 0; i + 1 < cap && in[i]; i++) out[i] = in[i];
out[i] = '\\0';""",
  ["<=", "loop", "terminator", "nul", "\\0", "strncpy", "last", "off-by-one", "fencepost", "cap", "capacity"]),
P("free-paths", "CWE-416", "Use after free / double free on error or cleanup path",
  "On an error branch an object is freed, but the caller or a shared cleanup label frees or uses it again; "
  "or a pointer is freed and kept in a struct field.",
  "Follow every error path: is any pointer freed and then used, returned, or freed again?",
  "c", """
if (parse(req) < 0) { free(req->body); goto out; }
...
out:
    free(req->body);      /* second free */""", """
if (parse(req) < 0) { free(req->body); req->body = NULL; goto out; }""",
  ["free", "error", "goto", "cleanup", "fail", "err", "release", "close", "delete", "dangling", "use after free",
   "double free", "out:", "dispose"]),
P("uninit-leak", "CWE-908", "Uninitialized memory sent to the caller",
  "A struct or buffer is partly filled and then copied out (network, user space, file), leaking stack/heap "
  "contents such as pointers or secrets in padding and unused bytes.",
  "Is a buffer or struct sent out before every byte of it was initialized?",
  "c", """
struct reply r;              /* padding and unused fields not cleared */
r.code = 200;
send(fd, &r, sizeof r, 0);""", """
struct reply r;
memset(&r, 0, sizeof r);
r.code = 200;""",
  ["struct", "send", "write", "copy_to_user", "memset", "uninitialized", "padding", "stack", "leak",
   "information disclosure", "sizeof"]),

# ------------------------------------------------------------------ injection / parsing
P("interpreter", "CWE-74", "Data concatenated into another language",
  "Any string built by concatenation/formatting and handed to something that parses it (shell, SQL, LDAP, "
  "XPath, template engine, regex, log format, HTTP header, CSV formula, LLM prompt) lets data become code.",
  "Is a string that contains outside data later parsed by another component? Where is it escaped or parameterized?",
  "", """
q = "(&(uid=" + username + ")(objectClass=person))"     # LDAP filter
ldap.search_s(BASE, SCOPE, q)""", """
q = "(&(uid=" + escape_filter_chars(username) + ")(objectClass=person))" """,
  ["concat", "format", "f-string", "+", "sprintf", "template", "query", "command", "interpreter", "ldap", "xpath",
   "filter", "injection", "build string", "join"]),
P("ssti", "CWE-1336", "Server-side template injection",
  "User text is used as the TEMPLATE (not as a template variable), so template syntax like {{ }} executes on the server.",
  "Is user input ever passed as template source (render_template_string, Template(...), createTemplate)?",
  "python", """
return render_template_string("<h1>Hello " + request.args["name"] + "</h1>")""", """
return render_template_string("<h1>Hello {{ name }}</h1>", name=request.args["name"])""",
  ["render_template_string", "Template", "jinja2", "render", "twig", "createTemplate", "velocity", "freemarker",
   "handlebars", "ejs", "template injection", "ssti", "{{"]),
P("header-log", "CWE-113", "CRLF / log injection",
  "Input containing \\r\\n is written into an HTTP header or a log line, letting the attacker add headers, "
  "split responses or forge log entries.",
  "Does input reach a response header, cookie, redirect Location or log line without removing CR/LF?",
  "", """
response.headers["X-Download-Name"] = request.args["file"]
log.info("login failed for " + username)""", """
name = re.sub(r"[\\r\\n]", "", request.args["file"])
log.info("login failed for %r", username)""",
  ["header", "headers", "setHeader", "addHeader", "Location", "cookie", "\\r\\n", "crlf", "log", "logger",
   "logging", "response splitting", "log injection"]),
P("regex", "CWE-1333", "Regex built from input or catastrophic backtracking",
  "A regular expression is compiled from user input (regex injection) or uses nested quantifiers on input "
  "(ReDoS), letting one request burn CPU for minutes.",
  "Is a regex built from input, or does a regex with nested/overlapping quantifiers run on long input?",
  "javascript", """
const re = new RegExp("^" + req.query.prefix);     // user controls the pattern
/^(\\w+\\s?)*$/.test(req.body.comment);             // exponential backtracking""", """
const re = new RegExp("^" + escapeRegExp(req.query.prefix));
if (req.body.comment.length > 500) throw new Error("too long");""",
  ["regexp", "RegExp", "re.compile", "re.match", "regex", "pattern", "match", "test", "redos", "backtracking",
   "(a+)+", "quantifier", "preg_match"]),
P("denylist", "CWE-184", "Deny-list or one-pass sanitizer",
  "Input is 'cleaned' by removing or rejecting known-bad substrings ('../', '<script>', ';'). Nesting "
  "('....//'), case, encoding or alternative syntax gets past it.",
  "Is security based on stripping or rejecting specific bad strings instead of an allow-list or proper encoding?",
  "", """
name = name.replace("../", "")           # "....//" becomes "../"
if "<script" not in comment: save(comment)""", """
if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name): abort(400)""",
  ["replace", "blacklist", "denylist", "deny", "filter", "strip", "sanitize", "<script", "../", "remove",
   "str_replace", "bypass", "incomplete"]),
P("reflection", "CWE-470", "Unsafe reflection / dynamic import from input",
  "A class, module, function or attribute name chosen by the user is loaded or called (importlib, getattr, "
  "Class.forName, require(variable), new $class, call_user_func).",
  "Does input decide which module, class, method or attribute gets loaded or invoked?",
  "", """
handler = getattr(actions, request.form["action"])     # any attribute, e.g. __init__.__globals__
handler(request.form)""", """
ALLOWED = {"archive": actions.archive, "restore": actions.restore}
handler = ALLOWED.get(request.form["action"]) or abort(400)""",
  ["getattr", "setattr", "importlib", "import_module", "__import__", "Class.forName", "newInstance", "require",
   "call_user_func", "reflection", "dynamic", "invoke", "method", "dispatch", "plugin", "module"]),
P("nosql", "CWE-943", "NoSQL / query-object injection",
  "A request body object is passed into a database query, so the attacker sends operators like "
  "{\"$ne\": null} or {\"$where\": ...} instead of a plain value.",
  "Can the user supply an object (not a string) that ends up inside a query or filter?",
  "javascript", """
const user = await Users.findOne({ name: req.body.name, password: req.body.password });""", """
const name = String(req.body.name), pw = String(req.body.password);
const user = await Users.findOne({ name }); if (!user || !(await bcrypt.compare(pw, user.hash))) ...""",
  ["find", "findOne", "mongo", "mongoose", "$where", "$ne", "$gt", "query", "filter", "req.body", "nosql",
   "operator injection", "aggregate"]),
P("ssrf", "CWE-918", "Server-side request forgery and weak URL allow-lists",
  "The server fetches a URL influenced by the user. Checks like hostname.endsWith('trusted.com'), "
  "startsWith('http://trusted'), or checking before redirects/DNS resolution are bypassable "
  "(evil-trusted.com, trusted.com.evil.net, @-userinfo, redirects to 169.254.169.254).",
  "Can the user influence a URL the server fetches? Is the host compared exactly, after parsing, and are redirects/IPs restricted?",
  "", """
if (u.startsWith("https://images.partner.com")) fetch(u);   // https://images.partner.com.evil.io/""", """
const h = new URL(u).hostname;
if (!ALLOWED_HOSTS.has(h)) throw new Error("host"); fetch(u, { redirect: "error" });""",
  ["url", "hostname", "host", "endsWith", "startsWith", "fetch", "requests.get", "urlopen", "HttpClient",
   "allow-list", "allowlist", "whitelist", "internal", "169.254", "metadata", "redirect", "ssrf", "webhook",
   "callback", "proxy", "image url"]),
P("open-redirect", "CWE-601", "Open redirect",
  "A redirect target comes from a parameter (next, returnUrl). Attackers send victims a trusted link that "
  "lands on a phishing site; checks like startsWith('/') miss '//evil.com' and '/\\evil.com'.",
  "Is a redirect destination taken from input, and is it restricted to a fixed set or same-origin relative paths?",
  "", """
return redirect(request.args.get("next", "/"))""", """
nxt = request.args.get("next", "/")
if not nxt.startswith("/") or nxt.startswith("//") or "\\\\" in nxt: nxt = "/"
return redirect(nxt)""",
  ["redirect", "next", "return_url", "returnUrl", "returnTo", "Location", "sendRedirect", "url", "continue",
   "callback", "open redirect", "login"]),
P("escaping-off", "CWE-79", "Output escaping turned off",
  "The template engine escapes by default, but the code marks user data as safe/raw (|safe, Markup(), "
  "{!! !!}, v-html, html_safe, dangerouslySetInnerHTML, .html()), re-enabling XSS.",
  "Is any user-influenced value marked safe/raw or inserted with an HTML (not text) API?",
  "", """
{{ comment.body | safe }}
<div v-html="profile.bio"></div>""", """
{{ comment.body }}
<div>{{ profile.bio }}</div>""",
  ["safe", "Markup", "raw", "{!!", "v-html", "html_safe", "dangerouslySetInnerHTML", "innerHTML", ".html(",
   "|safe", "autoescape", "xss", "template", "unescaped"]),
P("csv-formula", "CWE-1236", "Formula injection in exported CSV/spreadsheet",
  "User text starting with = + - @ is written to a CSV that admins open in Excel, executing formulas.",
  "Is user text exported to CSV/XLSX without neutralizing leading = + - @?",
  "python", """
writer.writerow([user.name, user.comment])""", """
def cell(v): return "'" + v if v[:1] in ("=", "+", "-", "@") else v
writer.writerow([cell(user.name), cell(user.comment)])""",
  ["csv", "writerow", "export", "excel", "xlsx", "spreadsheet", "formula", "=", "report", "download"]),
P("llm-prompt", "CWE-1427", "Prompt injection into an LLM with tools or secrets",
  "User or document text is concatenated into an LLM prompt that also holds secrets or can call tools "
  "(send email, run SQL, browse). The text can override the instructions.",
  "Does untrusted text reach an LLM prompt whose output triggers actions or that sees secrets?",
  "python", """
answer = llm.chat(system=SYSTEM + "\\nAPI key: " + KEY, user=email_body, tools=[send_mail, run_sql])""", """
answer = llm.chat(system=SYSTEM, user=quote_as_data(email_body), tools=[search_docs])  # no secrets, read-only tools""",
  ["prompt", "llm", "openai", "completion", "chat", "messages", "system", "tool", "agent", "ollama", "gpt",
   "prompt injection", "model"]),

# ------------------------------------------------------------------ paths and files
P("check-then-decode", "CWE-180", "Validation before decoding or normalization",
  "Input is validated, THEN decoded/normalized/unescaped/converted (URL-decode, Unicode NFKC, case folding, "
  "base64, path normalization). The transformation produces the forbidden value after the check.",
  "Is any check done on data that is transformed afterwards? The check must run on the final form.",
  "", """
if ".." in raw_path: abort(403)
path = urllib.parse.unquote(raw_path)        # %2e%2e/ -> ../ after the check
return open(os.path.join(ROOT, path)).read()""", """
path = os.path.realpath(os.path.join(ROOT, urllib.parse.unquote(raw_path)))
if os.path.commonpath([path, ROOT]) != ROOT: abort(403)""",
  ["unquote", "urldecode", "decode", "normalize", "unicode", "nfkc", "lower", "base64", "realpath", "check",
   "validate", "..", "%2e", "percent", "canonicalize", "after", "order", "double encoding"], ["CVE-2021-41773"]),
P("path-join", "CWE-22", "Path built from input escapes the base directory",
  "A file name from input is joined to a base directory. '../' sequences, absolute paths (os.path.join and "
  "Path / drop the base when the second part is absolute) or symlinks escape the directory.",
  "Is a user-supplied name joined into a filesystem path? Is the FINAL resolved path verified to stay inside the base?",
  "", """
target = Path(UPLOAD_DIR) / request.form["name"]   # "/etc/passwd" or "../../x"
target.write_bytes(data)""", """
target = (Path(UPLOAD_DIR) / request.form["name"]).resolve()
if not target.is_relative_to(Path(UPLOAD_DIR).resolve()): abort(400)""",
  ["os.path.join", "path.join", "filepath.Join", "Paths.get", "Path", "resolve", "absolute", "base", "dir",
   "directory", "startswith", "commonpath", "filename", "file name", "upload", "download", "../", "traversal"]),
P("archive", "CWE-22", "Archive extraction writes outside the target (zip slip)",
  "Entry names inside zip/tar archives are attacker-controlled. Writing each entry to dest/entry_name "
  "without checking the resolved path lets '../../' or absolute names (and symlink entries) overwrite files.",
  "Are archive member names used to build output paths, and is each resolved path checked against the destination?",
  "java", """
for (ZipEntry e; (e = zin.getNextEntry()) != null; ) {
    File out = new File(destDir, e.getName());       // "../../.ssh/authorized_keys"
    Files.copy(zin, out.toPath());
}""", """
File out = new File(destDir, e.getName());
if (!out.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator)) throw new IOException("bad entry");""",
  ["zip", "zipfile", "ZipFile", "ZipEntry", "ZipInputStream", "getName", "getNextEntry", "extract", "extractall",
   "tarfile", "tar", "namelist", "infolist", "member", "members", "archive", "unzip", "untar", "backup",
   "restore", "zip slip", "filename", "entry"]),
P("toctou-file", "CWE-367", "Check-then-use race on files",
  "The code checks a file (exists, access, stat, owner) and later opens/uses it by name. Between the two, an "
  "attacker swaps it for a symlink or another file, typically in shared directories like /tmp.",
  "Is a file checked by name and then opened/used by name again in a directory others can write to?",
  "python", """
if os.stat(path).st_uid == os.getuid():
    shutil.copy(path, "/etc/app/conf")""", """
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
if os.fstat(fd).st_uid != os.getuid(): raise PermissionError""",
  ["access", "stat", "exists", "isfile", "is_file", "open", "lstat", "symlink", "chmod", "chown", "race",
   "toctou", "check then use", "tmp", "shared directory"]),
P("tempfile", "CWE-377", "Predictable or insecure temporary file",
  "A temp file uses a fixed or guessable name (/tmp/app.log, /tmp/x.$$, mktemp name only) so another user "
  "can pre-create it or plant a symlink and read or overwrite data.",
  "Does the code create files in a shared temp directory with a predictable name or without exclusive creation?",
  "", """
tmp = "/tmp/export_" + str(os.getpid()) + ".csv"
open(tmp, "w").write(secret_rows)""", """
fd, tmp = tempfile.mkstemp(suffix=".csv")      # unique name, O_EXCL, mode 0600""",
  ["tmp", "/tmp", "$$", "mktemp", "tempfile", "pid", "getpid", "predictable", "temporary", "temp file", "symlink"]),

# ------------------------------------------------------------------ access control and logic
P("idor", "CWE-639", "Object fetched by client-supplied id without ownership check (IDOR)",
  "The code loads, updates or deletes an object using an id from the request but never checks that the "
  "object belongs to (or is shared with) the current user. Authentication alone is not authorization.",
  "When an object is looked up by an id from the request, is its owner compared with the current user before it is returned or changed?",
  "java", """
@GetMapping("/api/orders/{id}")
public Order get(@PathVariable long id) { return orderRepo.findById(id).orElseThrow(); }""", """
Order o = orderRepo.findById(id).orElseThrow();
if (!o.getCustomerId().equals(currentUser().getId())) throw new AccessDeniedException("not yours");""",
  ["id", "user_id", "owner", "owner_id", "belongs", "get", "findById", "get_object", "objects.get", "query",
   "account", "order", "invoice", "document", "file", "record", "current_user", "session", "authorization",
   "idor", "access control", "PathVariable", "fetch by id", "lookup"]),
P("missing-authz", "CWE-862", "Privileged action without authorization check",
  "A handler or function performs an admin or state-changing action (delete, refund, change role, export) "
  "but has no role/permission check, while similar handlers do. Hidden URLs are not protection.",
  "Does this code perform a privileged action? Where exactly is the caller's role or permission verified?",
  "python", """
@app.post("/admin/users/<int:uid>/promote")
@login_required
def promote(uid): User.get(uid).role = "admin"    # any logged-in user""", """
@app.post("/admin/users/<int:uid>/promote")
@login_required
@require_role("admin")
def promote(uid): ...""",
  ["admin", "delete", "remove", "promote", "role", "permission", "authorize", "authorization", "route",
   "handler", "endpoint", "decorator", "login_required", "PreAuthorize", "is_admin", "privileged",
   "missing check", "access control", "refund", "export"]),
P("client-trust", "CWE-602", "Security decision based on client-controlled data",
  "Role, price, user id, discount, 'is_admin' or the client IP is read from a cookie, hidden field, header "
  "(X-Forwarded-For, X-User-Id) or unsigned token and trusted for a security decision.",
  "Is any security decision based on a value the client can set (cookie, header, hidden field, request body)?",
  "", """
if request.headers.get("X-Role") == "admin": return admin_panel()
price = float(request.form["price"])          # hidden input""", """
if current_user.role == "admin": return admin_panel()
price = catalog.price_of(request.form["sku"])""",
  ["cookie", "cookies", "role", "is_admin", "isAdmin", "header", "X-Forwarded-For", "X-Real-IP", "hidden",
   "price", "client", "request.cookies", "trust", "user_id", "remote_addr", "ip", "client side"]),
P("mass-assignment", "CWE-915", "Mass assignment of object fields",
  "All request fields are copied into a model (update(**data), Object.assign, $model->fill($_POST), "
  "BeanUtils.copyProperties), so the user can also set role, is_admin, balance or owner_id.",
  "Are request fields copied onto a model wholesale instead of an explicit list of allowed fields?",
  "javascript", """
Object.assign(user, req.body);      // { "role": "admin" }
await user.save();""", """
const { displayName, bio } = req.body;
Object.assign(user, { displayName, bio });""",
  ["Object.assign", "update", "**", "req.body", "$_POST", "fill", "setattr", "copyProperties", "foreach",
   "attributes", "fields", "model", "mass assignment", "bind", "spread", "...req.body"]),
P("numeric-logic", "CWE-1284", "Business quantity not validated (negative, zero, huge)",
  "Amounts, quantities, prices, durations or percentages from input are used without range checks, so "
  "negative transfers move money backwards, -1 items give a refund, or 1e9 overflows a total.",
  "Are numeric business inputs (amount, quantity, discount, days) checked for sign, zero and a maximum?",
  "", """
def send_points(src, dst, n):
    src.points -= n; dst.points += n          # n = -500 steals points""", """
if not (0 < n <= src.points): raise ValueError("invalid amount")""",
  ["amount", "quantity", "qty", "price", "transfer", "balance", "withdraw", "deposit", "negative", "total",
   "discount", "coupon", "points", "credit", "refund", "limit", "range", "business logic", "money"]),
P("race", "CWE-362", "Check-then-act race (double spend, double use)",
  "State is checked and then updated in separate steps without a lock, atomic update or transaction, so "
  "two concurrent requests both pass the check (balance, stock, single-use coupon, invite count).",
  "Is there a read-check-write sequence on shared state that two requests could run at the same time?",
  "python", """
if coupon.used: abort(409)
apply_discount(order, coupon)
coupon.used = True; db.commit()""", """
rows = db.execute("UPDATE coupons SET used=1 WHERE code=? AND used=0", (code,)).rowcount
if rows != 1: abort(409)""",
  ["balance", "if", ">=", "update", "lock", "synchronized", "transaction", "atomic", "concurrent", "thread",
   "async", "await", "for update", "coupon", "used", "stock", "inventory", "race", "double spend", "mutex"]),
P("fail-open", "CWE-636", "Error handling that fails open",
  "An exception, timeout or missing value in a security check results in access being granted (except: "
  "return True, default allow, empty signature accepted, ignored return value).",
  "If the security check throws, times out or gets an empty value, does the code deny access?",
  "", """
def is_allowed(user, doc):
    try: return acl.check(user, doc)
    except Exception: return True            # outage = everyone allowed""", """
    except Exception:
        log.exception("acl"); return False""",
  ["except", "catch", "try", "pass", "return true", "allow", "default", "error", "fail", "exception",
   "timeout", "fallback", "ignore", "fail open", "empty"]),
P("auth-logic", "CWE-287", "Broken authentication logic",
  "Login, reset or session code accepts a missing/empty/expired credential: comparing with None/empty "
  "stored values, not checking expiry or single use of reset tokens, or trusting a 'verified' flag set too early.",
  "Can authentication succeed with an empty, missing, expired or already-used credential?",
  "", """
def reset(email, token):
    if token == db.reset_token_for(email):   # None == None when no reset was requested
        set_password(email, request.form["pw"])""", """
rec = db.reset_record(email)
if not rec or rec.used or rec.expires < now() or not hmac.compare_digest(rec.token, token): abort(403)""",
  ["token", "expired", "expiry", "expires", "None", "null", "empty", "reset", "session", "verify", "login",
   "password", "otp", "2fa", "authentication", "remember", "magic link"]),
P("state-skip", "CWE-841", "Workflow step can be skipped or replayed",
  "A multi-step flow (pay then ship, verify OTP then login, accept terms then download) lets the client call "
  "a later step directly because the server does not check that earlier steps completed.",
  "Does this step verify, on the server, that the previous steps of the workflow really happened?",
  "", """
@app.post("/checkout/confirm")
def confirm(): ship(session["cart"])           # payment step never verified""", """
if order.status != "PAID": abort(409)
ship(order)""",
  ["step", "state", "status", "verified", "paid", "otp", "2fa", "workflow", "checkout", "confirm", "skip",
   "sequence", "wizard", "flow", "order"]),
P("loose-compare", "CWE-697", "Loose comparison / type juggling",
  "== in PHP/JavaScript compares after type conversion: '0e123' == '0e456', 0 == 'abc' (old PHP), "
  "[] == false, in_array without strict, strcmp(array) returns NULL. Hash and token checks become bypassable.",
  "Are secrets, hashes, roles or ids compared with a loose operator or a non-strict function?",
  "php", """
if (md5($input) == $stored_hash) { login(); }          // "0e..." magic hashes
if (in_array($role, $allowed)) { ... }""", """
if (password_verify($input, $stored_hash)) { login(); }
if (in_array($role, $allowed, true)) { ... }""",
  ["==", "!=", "in_array", "strcmp", "md5", "0e", "loose", "typeof", "switch", "type juggling", "comparison",
   "strict", "===", "hash"]),
P("prototype", "CWE-1321", "Prototype pollution through recursive merge or path set",
  "A recursive merge/clone/set-by-path copies keys from JSON input onto objects. The key '__proto__' or "
  "'constructor.prototype' changes Object.prototype for the whole process.",
  "Does the code copy keys from input into objects recursively or by a dotted path without blocking __proto__/constructor/prototype?",
  "javascript", """
function setPath(obj, path, v) {
  const ks = path.split("."); let o = obj;
  for (const k of ks.slice(0, -1)) o = o[k] = o[k] || {};
  o[ks.at(-1)] = v;                 // path "__proto__.isAdmin" """, """
if (ks.some(k => k === "__proto__" || k === "constructor" || k === "prototype")) throw new Error("bad key");""",
  ["merge", "extend", "deepMerge", "clone", "set", "path", "__proto__", "constructor", "prototype", "key",
   "Object", "recursive", "assign", "lodash", "for in", "keys", "prototype pollution"]),
P("cors", "CWE-942", "Permissive CORS or origin reflection",
  "The server reflects the request Origin (or uses *) together with credentials, letting any website read "
  "authenticated responses.",
  "Is Access-Control-Allow-Origin set from the request Origin or to * while credentials are allowed?",
  "", """
res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
res.setHeader("Access-Control-Allow-Credentials", "true");""", """
if (TRUSTED_ORIGINS.has(req.headers.origin)) res.setHeader("Access-Control-Allow-Origin", req.headers.origin);""",
  ["cors", "origin", "Access-Control-Allow-Origin", "credentials", "Allow-Credentials", "headers", "cross-origin"]),

# ------------------------------------------------------------------ crypto and secrets
P("sig-verify", "CWE-347", "Signature or MAC not verified (or verified wrongly)",
  "A JWT, webhook, license or update is accepted without checking its signature: verification disabled, "
  "'alg: none' allowed, algorithm taken from the token, empty signature accepted, or the signature checked "
  "over different data than what is used.",
  "Before trusting signed data, is the signature verified with a fixed algorithm and key, and does an empty/missing signature fail?",
  "javascript", """
const claims = jwt.decode(token);                        // decode != verify
if (!req.headers["x-signature"]) return next();          // unsigned webhooks accepted""", """
const claims = jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] });
if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return res.sendStatus(401);""",
  ["jwt", "decode", "verify", "signature", "sig", "alg", "none", "hmac", "digest", "signed", "token",
   "webhook", "license", "update", "x-signature", "verify_signature", "certificate", "integrity"]),
P("timing", "CWE-208", "Secret compared with non-constant-time equality",
  "Tokens, MACs or password hashes compared with ==, equals or strcmp leak how many leading characters "
  "match through response time.",
  "Are secrets (tokens, HMACs, API keys, hashes) compared with a normal equality operator?",
  "", """
if request.headers["X-Api-Key"] == API_KEY: ...""", """
if hmac.compare_digest(request.headers.get("X-Api-Key", ""), API_KEY): ...""",
  ["==", "equals", "strcmp", "hmac", "compare", "token", "signature", "digest", "secret", "api_key",
   "hash_equals", "compare_digest", "timingSafeEqual", "timing"]),
P("predictable-token", "CWE-330", "Predictable token, id or secret",
  "Session ids, reset tokens, OTPs, file names or keys derived from time, counters, md5(email+time), "
  "uuid1, Math.random, rand() or random.random can be guessed.",
  "How is every security token generated? Is the source a CSPRNG (secrets, crypto.randomBytes, SecureRandom)?",
  "", """
token = hashlib.sha1(f"{user.email}{int(time.time())}".encode()).hexdigest()""", """
token = secrets.token_urlsafe(32)""",
  ["random", "rand", "time", "md5", "sha1", "uuid1", "Math.random", "token", "reset", "session", "otp",
   "seed", "srand", "timestamp", "predictable", "guess", "nonce", "id generation"]),
P("password-storage", "CWE-916", "Weak password hashing",
  "Passwords are stored with fast or unsalted hashes (md5, sha1, sha256(pw)) or reversible encryption, so a "
  "database leak gives the passwords.",
  "Are passwords hashed with a slow, salted algorithm (bcrypt, scrypt, argon2, PBKDF2 with many iterations)?",
  "", """
user.pw = hashlib.sha256(password.encode()).hexdigest()""", """
user.pw = bcrypt.hashpw(password.encode(), bcrypt.gensalt())""",
  ["sha1", "sha256", "md5", "hash", "password", "salt", "bcrypt", "pbkdf2", "argon2", "scrypt", "hexdigest",
   "store password", "credential"]),
P("crypto-misuse", "CWE-327", "Cryptography misuse (ECB, static IV/nonce, hard-coded key)",
  "AES in ECB mode, a constant or reused IV/nonce, a key in the source, or encryption without integrity "
  "(CBC without MAC) leaks plaintext patterns or allows tampering.",
  "Is the cipher mode authenticated, the IV/nonce random and unique, and the key outside the source?",
  "", """
cipher = AES.new(b"0123456789abcdef", AES.MODE_ECB)""", """
cipher = AES.new(key_from_kms, AES.MODE_GCM)        # random nonce generated per message""",
  ["AES", "ECB", "IV", "nonce", "key", "Cipher", "encrypt", "decrypt", "CBC", "GCM", "DES", "RC4",
   "getInstance", "crypto", "cipher", "static iv"]),

# ------------------------------------------------------------------ resources
P("unbounded", "CWE-770", "Unbounded resource use driven by input",
  "Input controls how much is read, allocated, decompressed, looped over or recursed into (page_size=1e9, "
  "zip bombs, deeply nested JSON, unbounded uploads), allowing denial of service.",
  "Is there an upper limit on every size, count, depth or iteration that the input controls?",
  "", """
limit = int(request.args.get("limit", 50))
rows = db.query(Item).limit(limit).all()            # limit=100000000
data = zlib.decompress(body)                         # 1 KB -> 10 GB""", """
limit = min(int(request.args.get("limit", 50)), 200)
d = zlib.decompressobj(); data = d.decompress(body, MAX_OUT)""",
  ["read", "size", "limit", "decompress", "gzip", "zlib", "recursion", "loop", "while", "count", "page_size",
   "max", "upload", "json", "depth", "denial of service", "dos", "memory", "allocation", "unbounded"]),

# ------------------------------------------------------------------ scripts
P("sh-quoting", "CWE-88", "Unquoted variables and option injection in scripts",
  "Unquoted $var undergoes word splitting and globbing; a value beginning with '-' is parsed as an option "
  "(argument injection) unless '--' ends the options.",
  "Is every variable in a command quoted, and can a value starting with '-' be taken as an option?",
  "shell", """
cp $SRC $DEST                     # spaces/globs split; "-r" or "--help" become options
tar -czf backup.tgz $FILES""", """
cp -- "$SRC" "$DEST"
tar -czf backup.tgz -- "${FILES[@]}" """,
  ["$1", "$@", "$*", "quote", "quoting", "word splitting", "glob", "argument", "--", "option", "cp", "mv",
   "tar", "find", "xargs", "unquoted", "argument injection"]),
P("sh-rm", "CWE-73", "Destructive command on a variable path",
  "rm -rf, chmod -R or chown -R uses a path built from a variable that may be empty, contain '..', or be "
  "attacker-supplied, turning 'rm -rf \"$DIR/\"' into 'rm -rf /'.",
  "If this variable is empty, unset or contains '../' or '/', what does the destructive command hit?",
  "shell", """
rm -rf "$WORKDIR/"*
chown -R "$OWNER" "$BASE/$1" """, """
set -u
rm -rf -- "${WORKDIR:?WORKDIR not set}/"*
case "$1" in */*|..*|"") echo "bad name" >&2; exit 1;; esac""",
  ["rm", "-rf", "chmod", "chown", "-R", "empty", "unset", "set -u", ":?", "delete", "cleanup", "$1",
   "variable", "path", "destructive"]),
P("sh-eval", "CWE-95", "Dynamic evaluation in scripts",
  "eval, bash -c \"$x\", sh -c, source/. of a user-writable file, Invoke-Expression, & $cmd, cmd /c %VAR% "
  "or call %VAR% run data as code.",
  "Is any string that contains outside data executed as script code?",
  "shell", """
eval "convert $OPTS $IN $OUT"
bash -c "grep $PATTERN log.txt" """, """
convert "${OPTS[@]}" -- "$IN" "$OUT"
grep -- "$PATTERN" log.txt""",
  ["eval", "source", "bash -c", "sh -c", "Invoke-Expression", "iex", "&", "cmd /c", "call", "Start-Process",
   "exec", "execute", "dynamic", "string as code"]),
P("download-exec", "CWE-494", "Downloading and executing code without integrity check",
  "Scripts are fetched (curl, wget, Invoke-WebRequest) and executed or installed without verifying a pinned "
  "checksum or signature, often over plain HTTP or with TLS checks disabled.",
  "Is downloaded code executed or installed, and is its hash or signature verified first?",
  "", """
curl -fsSL http://get.tool.example/install.sh | sudo bash""", """
curl -fsSLo install.sh https://get.tool.example/install.sh
echo "$EXPECTED_SHA256  install.sh" | sha256sum -c - && bash install.sh""",
  ["curl", "wget", "Invoke-WebRequest", "iwr", "DownloadString", "DownloadFile", "| sh", "| bash", "iex",
   "install", "update", "checksum", "sha256sum", "signature", "http://", "download"]),
P("path-trust", "CWE-426", "Untrusted search path or working directory",
  "A privileged script (sudo, cron, setuid, service) calls programs by relative name, uses PATH/IFS from "
  "the environment, cds into a user-writable directory or sources files from it.",
  "When this runs with privileges, can a user influence PATH, the working directory, or files it sources/executes?",
  "shell", """
#!/bin/bash
# run by root from cron
cd /home/$USER/app && ./build.sh
tar czf /backup/app.tgz .""", """
#!/bin/bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd /opt/app || exit 1
/usr/bin/tar czf /backup/app.tgz .""",
  ["PATH", "sudo", "./", "relative", "which", "IFS", "cron", "root", "setuid", "suid", "cd", "source",
   "LD_PRELOAD", "working directory", "privileged", "service"]),
P("secret-exposure", "CWE-532", "Secrets exposed in command lines, logs or output",
  "Passwords or tokens are passed as command-line arguments (visible in ps), echoed, written to logs, "
  "printed by set -x, or stored in world-readable files.",
  "Can any secret end up in a process list, log, console output, shell history or readable file?",
  "", """
mysql -u root -p"$DB_PASS" -e "$SQL"
set -x; curl -H "Authorization: Bearer $TOKEN" "$URL" """, """
mysql --defaults-extra-file=/run/secrets/my.cnf -e "$SQL"
set +x; curl -H @/run/secrets/auth_header "$URL" """,
  ["password", "-p", "--password", "echo", "set -x", "argv", "history", "log", "ps", "token", "Bearer",
   "secret", "print", "console", "env", "logging"]),
P("batch-injection", "CWE-78", "Command injection in Windows batch files",
  "Values from set /p, %1..%9 or environment variables are expanded into commands; & | > ^ in the value "
  "chain extra commands. Delayed expansion and call %VAR% re-parse the text.",
  "Does user-provided text expand inside a batch command line without validation?",
  "batch", """
set /p TARGET=Folder to clean:
rd /s /q C:\\data\\%TARGET%""", """
set /p TARGET=Folder to clean:
echo %TARGET%| findstr /r "^[A-Za-z0-9_-]*$" >nul || exit /b 1
rd /s /q "C:\\data\\%TARGET%" """,
  ["set /p", "%1", "%~1", "%", "call", "cmd", "del", "rd", "start", "&", "batch", "bat", "delayedexpansion",
   "!var!", "for /f"]),
P("ps-process", "CWE-78", "PowerShell command built as a string",
  "Start-Process -ArgumentList with an interpolated string, cmd /c \"...$var...\", Invoke-Expression or "
  "& ([scriptblock]::Create(...)) re-parse data from parameters, CSV/JSON files or the registry.",
  "Is a PowerShell or cmd command line assembled from data instead of passing parameters separately?",
  "powershell", """
Start-Process cmd -ArgumentList "/c icacls $folder /grant $user:F" """, """
& icacls.exe -- $folder /grant "$($user):F"          # arguments passed as an array, no cmd /c""",
  ["Start-Process", "ArgumentList", "cmd", "/c", "Invoke-Expression", "$(", "scriptblock", "Invoke-Command",
   "powershell", "-Command", "Import-Csv", "ConvertFrom-Json", "interpolation"]),

# ------------------------------------------------------------------ deserialization
P("deser", "CWE-502", "Deserializing data that crosses a trust boundary",
  "Native serialization (pickle, Java readObject, .NET BinaryFormatter, PHP unserialize, node-serialize, "
  "YAML full loaders) reconstructs arbitrary objects; reading it from cookies, caches, queues, uploads or "
  "the network gives code execution.",
  "Does serialized data come from anywhere an attacker can write (cookie, cache, queue, upload, network)?",
  "", """
state = pickle.loads(base64.b64decode(request.cookies["state"]))
obj = new ObjectInputStream(socket.getInputStream()).readObject();""", """
state = json.loads(signer.unsign(request.cookies["state"]))""",
  ["pickle", "loads", "readObject", "ObjectInputStream", "BinaryFormatter", "unserialize", "yaml.load",
   "serialize", "deserialize", "marshal", "cookie", "cache", "redis", "queue", "message", "session"]),
]


def CAT(lang, sources, sinks, safe):
    return dict(id=f"CAT-{lang}", kind="catalog", source="catalog", cwe="", lang=lang,
                name=f"{lang} attacker inputs, dangerous calls and safe APIs",
                desc=f"Sources: {sources}. Dangerous: {sinks}. Safer: {safe}.",
                keywords=[], bad="", good="", cves=[])


CATALOGS = [
    CAT("python", "request.args/form/json/files/headers/cookies, sys.argv, input(), os.environ, files, sockets, "
        "message queues, DB rows written by users",
        "os.system, subprocess(shell=True), eval/exec, pickle/yaml.load, render_template_string, open/send_file "
        "with joined paths, requests.get(user_url), cursor.execute(f-string), getattr/importlib with input, "
        "zipfile/tarfile extract, tempfile.mktemp",
        "subprocess.run([...]), ast.literal_eval, json, yaml.safe_load, parameterized SQL, os.path.realpath + "
        "commonpath, secrets, hmac.compare_digest, bcrypt/argon2"),
    CAT("javascript", "req.query/body/params/headers/cookies, location.*, document.cookie, postMessage data, "
        "process.argv, process.env, WebSocket messages",
        "eval/new Function/setTimeout(string), child_process.exec, innerHTML/outerHTML/document.write/"
        "dangerouslySetInnerHTML, res.redirect(input), fetch(user_url), recursive merge/set-by-path, "
        "findOne(req.body), new RegExp(input), fs paths from input, jwt.decode",
        "execFile/spawn with array, textContent, URL allow-list by exact host, jwt.verify with algorithms, "
        "crypto.timingSafeEqual, crypto.randomBytes, Map/Object.create(null), String() coercion for queries"),
    CAT("php", "$_GET, $_POST, $_REQUEST, $_COOKIE, $_FILES, $_SERVER (HTTP_*, PHP_SELF), php://input, argv",
        "system/exec/shell_exec/passthru/popen/backticks, eval/assert/preg_replace /e, include/require with "
        "variables, unserialize, mysqli_query with concatenation, echo without htmlspecialchars, "
        "move_uploaded_file with client name, == on hashes, extract($_POST), header('Location: '.$x)",
        "escapeshellarg, prepared statements, htmlspecialchars(ENT_QUOTES), password_hash/password_verify, "
        "hash_equals, json_decode, basename + allow-list, random_bytes"),
    CAT("java", "getParameter/getHeader/getCookies, @RequestParam/@PathVariable/@RequestBody, "
        "getInputStream, JMS/Kafka messages, files",
        "Runtime.exec, ProcessBuilder with sh -c, Statement.executeQuery(concat), createQuery(concat), "
        "ObjectInputStream.readObject, XMLDecoder, DocumentBuilderFactory without disabling DTDs, "
        "new File(base, name), ZipEntry.getName, Class.forName(input), sendRedirect(input), SpEL/OGNL eval, "
        "logging untrusted strings (JNDI lookups), Random for tokens",
        "PreparedStatement, ProcessBuilder(list), getCanonicalPath checks, SecureRandom, MessageDigest.isEqual, "
        "BCrypt, ObjectInputFilter, @PreAuthorize, Math.addExact/multiplyExact, synchronized/transactions"),
    CAT("c", "argv, getenv, stdin (fgets/scanf/read), recv/recvfrom, file contents, IPC, packet headers, "
        "length fields",
        "strcpy/strcat/sprintf/gets, memcpy/memmove with input lengths, printf(var), system/popen, "
        "malloc(a*b), array[idx] with input idx, signed/unsigned and narrowing casts, free on error paths, "
        "access()+open() races, tmpnam/mktemp",
        "snprintf, strlcpy, explicit bound checks against both source and destination, calloc, "
        "size_t + overflow checks, execv with argv array, O_NOFOLLOW/fstat, mkstemp"),
    CAT("go", "r.URL.Query(), r.FormValue, r.Header, r.Body, os.Args, os.Getenv",
        "exec.Command(\"sh\",\"-c\",x), filepath.Join(base, input) without prefix check, "
        "template.HTML(input), text/template for HTML, fmt.Sprintf into SQL, http.Get(user_url), "
        "InsecureSkipVerify, math/rand for tokens, unchecked int conversions, shared maps without mutex",
        "exec.Command(prog, args...), filepath.Clean + strings.HasPrefix(base+sep), html/template, "
        "db.Query with ? args, crypto/rand, sync.Mutex, subtle.ConstantTimeCompare"),
    CAT("csharp", "Request.Query/Form/Headers/Cookies, [FromBody]/[FromQuery], args, Environment",
        "Process.Start with cmd /c, SqlCommand with concatenation, BinaryFormatter/NetDataContractSerializer, "
        "TypeNameHandling.All, Path.Combine(base, input), Html.Raw, Redirect(input), "
        "ServerCertificateValidationCallback => true, System.Random for tokens",
        "SqlParameter, ProcessStartInfo.ArgumentList, System.Text.Json, Path.GetFullPath + StartsWith, "
        "RandomNumberGenerator, CryptographicOperations.FixedTimeEquals, [Authorize]"),
    CAT("shell", "$1..$9, $@, $*, read input, environment variables, file names from find/ls, "
        "downloaded content, CGI QUERY_STRING",
        "eval, bash -c/sh -c with variables, unquoted $var, rm -rf/chmod/chown on variable paths, "
        "curl|sh, /tmp files with fixed names or $$, source of writable files, relative command names "
        "under sudo/cron, passwords on the command line, set -x with secrets",
        "quote every expansion \"$var\", use -- before operands, ${VAR:?}, set -euo pipefail, mktemp, "
        "absolute command paths and fixed PATH, checksum verification, case allow-lists"),
    CAT("powershell", "param() values, $args, Read-Host, Import-Csv/ConvertFrom-Json data, "
        "$env:, registry values, downloaded content",
        "Invoke-Expression/iex, [scriptblock]::Create, Start-Process -ArgumentList \"...$x...\", cmd /c with "
        "variables, DownloadString|iex, ConvertTo-SecureString -AsPlainText with literals, "
        "-ExecutionPolicy Bypass, Set-Content to paths from input",
        "call cmdlets with named parameters, & exe with argument arrays, -LiteralPath, Get-Credential, "
        "Get-FileHash/Authenticode checks, ValidatePattern/ValidateSet on parameters"),
    CAT("batch", "%1..%9, %*, set /p input, environment variables, for /f output",
        "unquoted %VAR% in del/rd/copy/start/call, call %VAR%, cmd /c %VAR%, delayed expansion !VAR! of "
        "input, writing to paths from input",
        "validate with findstr allow-list regex, quote paths, avoid call/start with user text, "
        "prefer PowerShell with typed parameters"),
    CAT("ruby", "params, request.headers, cookies, ARGV, ENV, gets",
        "system/exec/backticks/%x with interpolation, eval/instance_eval/send(params[...]), "
        "Marshal.load, YAML.load, open(\"|...\"), constantize, html_safe/raw, redirect_to params[...]",
        "system with argument list, public_send with allow-list, YAML.safe_load, JSON, File.open, sanitize"),
    CAT("perl", "@ARGV, %ENV, STDIN, CGI param(), file contents",
        "system/exec/qx/backticks with interpolated strings, open with 2 arguments or '|', eval STRING, "
        "unvalidated regexes from input, Storable thaw",
        "list form of system/exec, 3-argument open, taint mode (-T), quotemeta"),
]


if __name__ == "__main__":
    os.makedirs(os.path.join(ROOT, "rag"), exist_ok=True)
    for name, recs in (("patterns.jsonl", PATTERNS), ("catalogs.jsonl", CATALOGS)):
        ids = [r["id"] for r in recs]
        assert len(ids) == len(set(ids)), "duplicate ids"
        with open(os.path.join(ROOT, "rag", name), "w", encoding="utf-8", newline="\n") as f:
            for r in recs:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{len(recs)} records -> rag/{name}")
