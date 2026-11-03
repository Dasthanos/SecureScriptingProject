"""Gercek CVE vakalarindan RAG kayitlari -> rag/cve_seed.jsonl (seed_kb.py ile ayni sema).
Kodlar vaka mantigini anlatan KISALTILMIS ornek kaliplardir, birebir yama kodu degildir.
CWE secimlerini sunumdan once NVD sayfasindan bir kez dogrulayin."""
import json, os

C = lambda cve, cwe, name, desc, lang, bad, good, kw: dict(
    id=f"{cve}", cwe=cwe, name=name, desc=desc, lang=lang, bad=bad.strip("\n"),
    good=good.strip("\n"), keywords=kw, cves=[cve], source="cve")

CVES = [
C("CVE-2014-0160", "CWE-125", "Heartbleed: attacker-controlled length used in memcpy",
  "TLS heartbeat copies 'payload' bytes back to the peer using a length field taken from the request without checking it against the real record size, leaking heap memory.", "c",
  "unsigned int payload = n2s(p);   /* attacker length */\nbp = malloc(payload + 19);\nmemcpy(bp, pl, payload);",
  "if (1 + 2 + payload + 16 > s->s3->rrec.length) return 0;  /* silently discard */\nmemcpy(bp, pl, payload);",
  ["memcpy", "payload", "length", "heartbeat", "tls", "ssl", "out-of-bounds read", "n2s", "malloc"]),
C("CVE-2014-6271", "CWE-78", "Shellshock: environment variable parsed as shell code",
  "Request data is placed in environment variables (CGI) and a bash process is started; bash executes commands trailing a function definition in a variable.", "c",
  "setenv(\"HTTP_USER_AGENT\", ua, 1);   /* from request header */\nsystem(\"/bin/bash handler.sh\");",
  "/* do not pass request data via environment to bash; validate and use execv with a clean env */",
  ["setenv", "putenv", "environ", "bash", "cgi", "system", "popen", "user-agent", "environment", "command injection"]),
C("CVE-2021-44228", "CWE-917", "Log4Shell: attacker string logged and expanded via JNDI lookup",
  "Logging a user-controlled string lets the logging library resolve ${jndi:ldap://...} lookups, loading remote code.", "java",
  "logger.error(\"Login failed for user: \" + username);   // username from request",
  "logger.error(\"Login failed for user: {}\", sanitize(username));   // lookups disabled (log4j >= 2.17)",
  ["log4j", "logger", "jndi", "lookup", "ldap", "getparameter", "getheader", "log", "rce", "expression"]),
C("CVE-2016-5195", "CWE-362", "Dirty COW: race in copy-on-write handling",
  "Kernel drops the page lock and retries a write fault as read-only; a concurrent MADV_DONTNEED makes the retry map the original read-only page for writing.", "c",
  "ret = faultin_page(vma, addr, &flags);   /* COW broken */\nflags &= ~FOLL_WRITE;                    /* retry as read: maps original page */\ngoto retry;                              /* page may be dropped meanwhile */",
  "ret = faultin_page(vma, addr, &flags);\nif (ret == 0) flags |= FOLL_COW;   /* remember COW was done, re-check on retry */",
  ["race condition", "madvise", "mmap", "copy-on-write", "cow", "toctou", "thread", "proc/self/mem", "retry"]),
C("CVE-2021-4034", "CWE-787", "PwnKit: argc == 0 makes argv[1] read the environment",
  "pkexec assumes argc >= 1; with an empty argv the loop reads argv[1] which is envp[0], and later writes back into the environment, re-introducing unsafe variables.", "c",
  "for (n = 1; n < argc; n++) { ... }\npath = g_strdup(argv[1]);   /* argc may be 0: this is envp[0] */",
  "if (argc < 2) { fprintf(stderr, \"usage: ...\\n\"); exit(1); }",
  ["argv", "argc", "envp", "setuid", "pkexec", "getenv", "out-of-bounds", "privilege escalation", "suid"]),
C("CVE-2021-3156", "CWE-787", "Baron Samedit: backslash unescape runs past string end",
  "sudo unescapes arguments with a loop that skips a backslash before copying; a trailing single backslash makes it copy past the NUL terminator into a too-small heap buffer.", "c",
  "while (*from) {\n    if (from[0] == '\\\\' && !isspace((unsigned char)from[1]))\n        from++;            /* from[1] may be NUL */\n    *to++ = *from++;\n}",
  "if (from[0] == '\\\\' && from[1] != '\\0' && !isspace((unsigned char)from[1])) from++;",
  ["sudo", "backslash", "heap overflow", "unescape", "isspace", "while", "argv", "off-by-one", "nul"]),
C("CVE-2017-5638", "CWE-20", "Struts 2: Content-Type header evaluated as OGNL",
  "An invalid Content-Type header is placed in an error message that is then evaluated as an OGNL expression, giving remote code execution.", "java",
  "String msg = \"Invalid content type: \" + request.getHeader(\"Content-Type\");\nObject v = Ognl.getValue(msg, ctx, root);   // header reaches expression evaluator",
  "String msg = \"Invalid content type\";   // never evaluate request data as an expression",
  ["ognl", "struts", "content-type", "getheader", "expression", "evaluate", "el", "rce", "multipart"]),
C("CVE-2022-22965", "CWE-94", "Spring4Shell: data binding reaches class.module.classLoader",
  "Request parameters are bound to bean properties by path, so class.module.classLoader.* is reachable and lets an attacker change logging/classloader settings and write a web shell.", "java",
  "@PostMapping(\"/greet\")\npublic String greet(Greeting g) { ... }   // binds every request parameter to the bean",
  "binder.setDisallowedFields(\"class.*\", \"Class.*\", \"*.class.*\", \"*.Class.*\");",
  ["databinder", "binder", "requestmapping", "postmapping", "classloader", "bean", "getparameter", "modelattribute", "spring"]),
C("CVE-2021-41773", "CWE-22", "Apache 2.4.49: path traversal via check-before-decode",
  "The server rejects '..' and only afterwards URL-decodes the path, so %2e%2e/ becomes ../ after the check and escapes the document root.", "c",
  "if (contains_dotdot(path)) return 403;   /* check first */\nurl_decode(path);                         /* %2e%2e/ -> ../ after the check */\nfd = open(path, O_RDONLY);",
  "url_decode(path);\nrealpath(path, resolved);\nif (strncmp(resolved, DOCROOT, strlen(DOCROOT)) != 0) return 403;",
  ["path traversal", "../", "%2e", "url_decode", "open", "realpath", "decode", "normalize", "docroot", "filename"]),
]

if __name__ == "__main__":
    os.makedirs("rag", exist_ok=True)
    with open("rag/cve_seed.jsonl", "w", encoding="utf-8") as f:
        for r in CVES:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(CVES)} CVE kaydi -> rag/cve_seed.jsonl")
