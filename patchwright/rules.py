"""Find vulnerable code. Python is parsed with ast (precise positions for safe rewrites); JS/TS uses focused patterns."""

import ast
import re

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _name(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return (_name(n.value) + "." if _name(n.value) else "") + n.attr
    return ""


def _dynamic(n):
    """True when a string is built from runtime values (f-string, +, %, .format)."""
    if isinstance(n, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod)):
        return not (isinstance(n.left, ast.Constant) and isinstance(n.right, ast.Constant))
    return bool(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format"
    )


def _kw(call, k):
    return next((w.value for w in call.keywords if w.arg == k), None)


def py(src, path):
    """Return the findings for one Python source file."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    out = []

    def add(node, rule, title, cwe, sev, why):
        out.append(
            {
                "rule": rule,
                "title": title,
                "cwe": cwe,
                "severity": sev,
                "file": path,
                "line": node.lineno,
                "col": node.col_offset,
                "end_line": node.end_lineno,
                "end_col": node.end_col_offset,
                "why": why,
                "lang": "python",
            }
        )

    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        f = _name(n.func)
        last = f.split(".")[-1]
        if (
            last in ("execute", "executemany", "executescript", "raw", "read_sql")
            and n.args
            and _dynamic(n.args[0])
        ):
            add(
                n,
                "sql-injection",
                "SQL built from user input",
                "CWE-89",
                "critical",
                "The query text is assembled with string formatting, so input can change the SQL itself.",
            )
        elif f.startswith(("subprocess.", "os.")) and last in (
            "run",
            "call",
            "check_call",
            "check_output",
            "Popen",
            "system",
            "popen",
        ):
            sh = _kw(n, "shell")
            if last in ("system", "popen") and n.args and not isinstance(n.args[0], ast.Constant):
                add(
                    n,
                    "command-injection",
                    "Shell command built from input",
                    "CWE-78",
                    "critical",
                    "os.system / os.popen pass the string to a shell.",
                )
            elif (
                isinstance(sh, ast.Constant)
                and sh.value is True
                and n.args
                and not isinstance(n.args[0], ast.Constant)
            ):
                add(
                    n,
                    "command-injection",
                    "shell=True with a dynamic command",
                    "CWE-78",
                    "critical",
                    "Shell metacharacters in the input run extra commands.",
                )
        elif f in ("eval", "exec") and n.args and not isinstance(n.args[0], ast.Constant):
            add(
                n,
                "code-injection",
                f"{f}() on dynamic input",
                "CWE-95",
                "critical",
                "Arbitrary Python runs with the server's permissions.",
            )
        elif (
            f == "yaml.load"
            and not (_kw(n, "Loader") and "Safe" in _name(_kw(n, "Loader")))
            and len(n.args) < 2
        ):
            add(
                n,
                "unsafe-yaml",
                "yaml.load without SafeLoader",
                "CWE-502",
                "high",
                "YAML tags can construct arbitrary Python objects.",
            )
        elif f in ("pickle.loads", "pickle.load", "cPickle.loads", "dill.loads", "marshal.loads"):
            add(
                n,
                "unsafe-deserialization",
                f"{f} on untrusted data",
                "CWE-502",
                "critical",
                "Unpickling attacker data executes code.",
            )
        elif (
            f == "open"
            and n.args
            and isinstance(n.args[0], ast.Call)
            and _name(n.args[0].func) == "os.path.join"
            and any(not isinstance(a, ast.Constant) for a in n.args[0].args)
        ):
            add(
                n,
                "path-traversal",
                "File path joined from input",
                "CWE-22",
                "high",
                "'../' in the name escapes the folder; an absolute name replaces it.",
            )
        elif (
            f.split(".")[0] in ("requests", "httpx", "urllib")
            and last in ("get", "post", "put", "request", "urlopen")
            and n.args
            and not isinstance(n.args[0], ast.Constant)
            and _name(getattr(n.args[0], "func", None) or ast.Name("")) != "_safe_url"
        ):
            add(
                n,
                "ssrf",
                "Server fetches a user-supplied URL",
                "CWE-918",
                "high",
                "Callers can reach internal services and cloud metadata (169.254.169.254).",
            )
        elif (
            last == "run"
            and isinstance(_kw(n, "debug"), ast.Constant)
            and _kw(n, "debug").value is True
        ):
            add(
                n,
                "debug-mode",
                "Debug server enabled",
                "CWE-489",
                "high",
                "The Werkzeug debugger gives a remote Python console.",
            )
        elif f in ("hashlib.md5", "hashlib.sha1") and n.args:
            add(
                n,
                "weak-hash",
                f"{f} for security data",
                "CWE-328",
                "medium",
                "Collision-prone hash; use SHA-256 or Argon2id for passwords.",
            )
        elif isinstance(_kw(n, "verify"), ast.Constant) and _kw(n, "verify").value is False:
            add(
                n,
                "tls-verify-off",
                "TLS certificate check disabled",
                "CWE-295",
                "high",
                "Traffic can be intercepted with any certificate.",
            )
    return out


JS = [
    (
        "xss-innerhtml",
        r"\.(innerHTML|outerHTML)\s*=\s*(?!['\"`][^'\"`$+]*['\"`]\s*;?$)",
        "HTML injected from a variable",
        "CWE-79",
        "high",
        "Script in the value runs in the user's browser.",
    ),
    (
        "xss-docwrite",
        r"document\.write\(\s*[^'\"`)]",
        "document.write with dynamic content",
        "CWE-79",
        "high",
        "Script in the value runs in the page.",
    ),
    (
        "command-injection",
        r"\bexec(Sync)?\(\s*(`[^`]*\$\{|[^'\"`)][^)]*\+)",
        "child_process.exec with interpolation",
        "CWE-78",
        "critical",
        "The string goes to a shell; metacharacters run extra commands.",
    ),
    (
        "code-injection",
        r"(?<![.\w])(eval|Function)\(\s*[^'\"`)\s]",
        "eval / new Function on dynamic input",
        "CWE-95",
        "critical",
        "Arbitrary JavaScript runs.",
    ),
    (
        "sql-injection",
        r"\.(query|execute|raw)\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)",
        "SQL built with string interpolation",
        "CWE-89",
        "critical",
        "Input can change the SQL itself.",
    ),
    (
        "tls-verify-off",
        r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0",
        "TLS certificate check disabled",
        "CWE-295",
        "high",
        "Traffic can be intercepted.",
    ),
    (
        "open-redirect",
        r"res\.redirect\(\s*req\.(query|body|params)",
        "Redirect to a user-supplied URL",
        "CWE-601",
        "medium",
        "Phishing links can bounce through your domain.",
    ),
]
JSC = [(r, re.compile(p), t, c, s, w) for r, p, t, c, s, w in JS]


def js(src, path):
    """Return the findings for one JavaScript source file."""
    out = []
    for i, line in enumerate(src.splitlines(), 1):
        if line.strip().startswith("//"):
            continue
        for r, rx, t, c, s, w in JSC:
            m = rx.search(line)
            if m:
                out.append(
                    {
                        "rule": r,
                        "title": t,
                        "cwe": c,
                        "severity": s,
                        "file": path,
                        "line": i,
                        "col": m.start(),
                        "end_line": i,
                        "end_col": len(line),
                        "why": w,
                        "lang": "javascript",
                    }
                )
    return out
