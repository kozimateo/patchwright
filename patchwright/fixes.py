"""Rewrite vulnerable code. Python fixes rebuild the exact AST node and splice it back; JS fixes rewrite the line.
Every fix returns (new_source, note, behaviour_change) or None when no safe automatic fix exists."""

import ast
import json
import os
import re
import urllib.request

HELPERS = {
    "safe_path": '''
def _safe_path(base, *parts):
    """join under base and refuse anything that escapes it (patchwright)"""
    root = os.path.realpath(base)
    full = os.path.realpath(os.path.join(root, *parts))
    if os.path.commonpath([root, full]) != root:
        raise ValueError("path escapes " + base)
    return full
''',
    "safe_url": '''
def _safe_url(url, allowed_schemes=("https",)):
    """refuse private, loopback and link-local targets (patchwright)"""
    import ipaddress, socket
    from urllib.parse import urlparse
    u = urlparse(url)
    if u.scheme not in allowed_schemes or not u.hostname:
        raise ValueError("URL not allowed")
    for info in socket.getaddrinfo(u.hostname, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("URL points to an internal address")
    return url
''',
}


def _seg(src, n):
    """Character offsets of an ast node (ast columns are UTF-8 byte offsets)."""
    lines = src.splitlines(keepends=True)

    def offset(line_no, col):
        prefix = sum(len(x) for x in lines[: line_no - 1])
        return prefix + len(lines[line_no - 1].encode()[:col].decode(errors="ignore"))

    return offset(n.lineno, n.col_offset), offset(n.end_lineno, n.end_col_offset)


def _find(tree, f):
    for n in ast.walk(tree):
        if (
            isinstance(n, ast.Call)
            and n.lineno == f["line"]
            and n.col_offset == f["col"]
            and n.end_lineno == f["end_line"]
            and n.end_col_offset == f["end_col"]
        ):
            return n
    return None


def _parts(node):
    """Flatten an f-string / + chain into [('s', text) | ('e', expr)]"""
    if isinstance(node, ast.JoinedStr):
        return [
            ("s", v.value) if isinstance(v, ast.Constant) else ("e", v.value) for v in node.values
        ]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _parts(node.left) + _parts(node.right)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [("s", node.value)]
    return [("e", node)]


def _placeholder(src):
    return "%s" if re.search(r"psycopg|pymysql|MySQLdb|mysql\.connector|asyncpg", src) else "?"


def _sql(src, tree, f):
    call = _find(tree, f)
    arg = call.args[0]
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
        return None
    ph = _placeholder(src)
    parts = _parts(arg)
    sql, params = "", []
    for i, (k, v) in enumerate(parts):
        if k == "s":
            sql += v
            continue
        pre, post = "", ""
        m = re.search(r"(['\"])(%?)$", sql)
        nxt = parts[i + 1][1] if i + 1 < len(parts) and parts[i + 1][0] == "s" else ""
        if m and re.match(r"%?" + re.escape(m.group(1)), nxt):
            pre = m.group(2)
            sql = sql[: m.start()]
            mm = re.match(r"(%?)" + re.escape(m.group(1)), nxt)
            post = mm.group(1)
            parts[i + 1] = ("s", nxt[mm.end() :])
        sql += ph
        e = v
        if pre or post:
            e = (
                ast.BinOp(ast.BinOp(ast.Constant(pre), ast.Add(), v), ast.Add(), ast.Constant(post))
                if pre and post
                else ast.BinOp(ast.Constant(pre), ast.Add(), v)
                if pre
                else ast.BinOp(v, ast.Add(), ast.Constant(post))
            )
        params.append(e)
    new = ast.Call(
        call.func, [ast.Constant(sql), ast.Tuple(params, ast.Load())] + call.args[1:], call.keywords
    )
    return new, f"Parameterised query: values are sent separately with '{ph}' placeholders.", False


def _shell(src, tree, f):
    call = _find(tree, f)
    fn = ast.unparse(call.func)
    if fn in ("os.system", "os.popen"):
        return None
    parts = _parts(call.args[0])
    argv = []
    buf = ""
    for k, v in parts:
        if k == "s":
            buf += v
        else:
            toks = buf.split()
            buf = ""
            argv += [ast.Constant(t) for t in toks]
            argv.append(v)
    argv += [ast.Constant(t) for t in buf.split()]
    if any(isinstance(a, ast.Constant) and re.search(r"[|;&><`$]", a.value) for a in argv):
        return None
    kws = [k for k in call.keywords if k.arg != "shell"]
    return (
        ast.Call(call.func, [ast.List(argv, ast.Load())] + call.args[1:], kws),
        "Argument list without a shell: input is one argument, never a command.",
        False,
    )


def _eval(src, tree, f):
    call = _find(tree, f)
    if ast.unparse(call.func) != "eval":
        return None
    return (
        ast.Call(ast.Attribute(ast.Name("ast"), "literal_eval", ast.Load()), call.args[:1], []),
        "ast.literal_eval only accepts literals (numbers, strings, lists, dicts). Expressions such as 2+2 are rejected.",
        True,
    )


def _yaml(src, tree, f):
    call = _find(tree, f)
    return (
        ast.Call(ast.Attribute(ast.Name("yaml"), "safe_load", ast.Load()), call.args[:1], []),
        "yaml.safe_load builds only plain data types.",
        False,
    )


def _pickle(src, tree, f):
    call = _find(tree, f)
    fn = "loads" if ast.unparse(call.func).endswith("loads") else "load"
    return (
        ast.Call(ast.Attribute(ast.Name("json"), fn, ast.Load()), call.args[:1], []),
        "JSON instead of pickle: data only, no code. Clients must now send JSON.",
        True,
    )


def _path(src, tree, f):
    call = _find(tree, f)
    j = call.args[0]
    return (
        ast.Call(
            call.func, [ast.Call(ast.Name("_safe_path"), j.args, [])] + call.args[1:], call.keywords
        ),
        "Path is resolved and must stay inside the base folder.",
        False,
        "safe_path",
    )


def _ssrf(src, tree, f):
    call = _find(tree, f)
    return (
        ast.Call(
            call.func,
            [ast.Call(ast.Name("_safe_url"), call.args[:1], [])] + call.args[1:],
            call.keywords,
        ),
        "Only https URLs that resolve to public addresses are fetched.",
        False,
        "safe_url",
    )


def _debug(src, tree, f):
    call = _find(tree, f)
    kws = [
        ast.keyword(
            "debug",
            ast.Compare(
                ast.Call(
                    ast.Attribute(
                        ast.Attribute(ast.Name("os"), "environ", ast.Load()), "get", ast.Load()
                    ),
                    [ast.Constant("FLASK_DEBUG")],
                    [],
                ),
                [ast.Eq()],
                [ast.Constant("1")],
            ),
        )
        if k.arg == "debug"
        else (
            ast.keyword("host", ast.Constant("127.0.0.1"))
            if k.arg == "host" and isinstance(k.value, ast.Constant) and k.value.value == "0.0.0.0"
            else k
        )
        for k in call.keywords
    ]
    return (
        ast.Call(call.func, call.args, kws),
        "Debugger only when FLASK_DEBUG=1, bound to localhost.",
        False,
    )


def _hash(src, tree, f):
    call = _find(tree, f)
    return (
        ast.Call(
            ast.Attribute(ast.Name("hashlib"), "sha256", ast.Load()), call.args, call.keywords
        ),
        "SHA-256 instead of MD5/SHA-1. Stored hashes need a migration.",
        True,
    )


def _tls(src, tree, f):
    call = _find(tree, f)
    return (
        ast.Call(call.func, call.args, [k for k in call.keywords if k.arg != "verify"]),
        "Certificate verification restored.",
        False,
    )


PY = {
    "sql-injection": _sql,
    "command-injection": _shell,
    "code-injection": _eval,
    "unsafe-yaml": _yaml,
    "unsafe-deserialization": _pickle,
    "path-traversal": _path,
    "ssrf": _ssrf,
    "debug-mode": _debug,
    "weak-hash": _hash,
    "tls-verify-off": _tls,
}
NEEDS = {"code-injection": "ast", "unsafe-deserialization": "json", "debug-mode": "os"}


def _ensure_import(src, mod):
    if re.search(rf"^import\s+([\w, ]*\b{mod}\b)|^from\s+{mod}\s+import", src, re.M):
        return src
    m = list(re.finditer(r"^(import .*|from .* import .*)\n", src, re.M))
    at = m[0].start() if m else 0
    return src[:at] + f"import {mod}\n" + src[at:]


def _add_helper(src, name):
    if f"def _{name}(" in src:
        return src
    m = list(re.finditer(r"^(import .*|from .* import .*)\n", src, re.M))
    at = m[-1].end() if m else 0
    return src[:at] + "\n" + HELPERS[name] + "\n" + src[at:]


def fix_python(src, findings):
    """Apply fixes bottom-up so earlier offsets stay valid."""
    applied = []
    need = set()
    helpers = set()
    for f in sorted(findings, key=lambda x: (x["line"], x["col"]), reverse=True):
        fn = PY.get(f["rule"])
        if not fn:
            continue
        tree = ast.parse(src)
        try:
            r = fn(src, tree, f)
        except Exception:
            r = None
        if not r:
            continue
        node, note, change = r[:3]
        ast.fix_missing_locations(node)
        a, b = _seg(src, _find(tree, f))
        src = src[:a] + ast.unparse(node) + src[b:]
        if f["rule"] in NEEDS:
            need.add(NEEDS[f["rule"]])
        if len(r) > 3:
            helpers.add(r[3])
            need.add("os")
        applied.append(
            {"finding": f, "note": note, "behaviour_change": change, "method": "codemod"}
        )
    for h in helpers:
        src = _add_helper(src, h)
    for m in sorted(need):
        src = _ensure_import(src, m)
    return src, applied


def fix_js(src, findings):
    """Apply the JavaScript codemods to ``src`` and return the new source and the fixes."""
    lines = src.splitlines(keepends=True)
    applied = []
    for f in findings:
        i = f["line"] - 1
        L = lines[i]
        new = None
        note = ""
        change = False
        if f["rule"] == "xss-innerhtml":
            new = re.sub(r"\.(innerHTML|outerHTML)\s*=", ".textContent =", L, count=1)
            note = "textContent renders the value as text, never as HTML."
            change = True
        elif f["rule"] == "command-injection":
            m = re.search(r"\bexec(Sync)?\(\s*`([^`]*)`", L)
            if m and not re.search(r"[|;&><]", m.group(2)):
                toks = re.split(r"(\$\{[^}]+\})", m.group(2))
                argv = []
                for t in toks:
                    if t.startswith("${"):
                        argv.append(t[2:-1].strip())
                    else:
                        argv += [json.dumps(x) for x in t.split()]
                fn = "execFileSync" if m.group(1) else "execFile"
                new = L[: m.start()] + f"{fn}({argv[0]}, [{', '.join(argv[1:])}]" + L[m.end() :]
                new = re.sub(r"const\s*\{\s*exec\s*\}", "const { execFile }", new)
                note = "execFile passes arguments directly, with no shell."
        elif f["rule"] == "tls-verify-off":
            new = re.sub(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true", L)
            new = re.sub(r"^.*NODE_TLS_REJECT_UNAUTHORIZED.*\n?", "", new)
            note = "Certificate verification restored."
        if new is not None and new != L:
            lines[i] = new
            applied.append(
                {"finding": f, "note": note, "behaviour_change": change, "method": "codemod"}
            )
    src = "".join(lines)
    if any(a["finding"]["rule"] == "command-injection" for a in applied):
        src = re.sub(
            r"const\s*\{\s*exec\s*\}\s*=\s*require\(", "const { execFile } = require(", src
        )
    return src, applied


def ai_fix(src, f, lang):
    """Request a model-written patch for a finding that has no codemod.

    Disabled unless PATCHWRIGHT_AI_KEY is set. Works with any service that
    exposes an OpenAI-compatible chat completions endpoint.
    """
    key = os.environ.get("PATCHWRIGHT_AI_KEY")
    if not key:
        return None
    url = os.environ.get("PATCHWRIGHT_AI_URL", "https://api.openai.com/v1/chat/completions")
    model = os.environ.get("PATCHWRIGHT_AI_MODEL", "gpt-4o-mini")
    lines = src.splitlines()
    first, last = max(0, f["line"] - 12), min(len(lines), f["line"] + 12)
    excerpt = "\n".join(f"{n + 1}: {lines[n]}" for n in range(first, last))
    prompt = (
        f"Fix this {f['cwe']} ({f['title']}) on line {f['line']} of a {lang} file. "
        "Keep behaviour for valid input; reject unsafe input. Return JSON only: "
        '{"start": <first line replaced>, "end": <last line replaced>, '
        '"code": "<replacement lines>", "note": "<one sentence>"}.\n\n' + excerpt
    )
    body = {"model": model, "max_tokens": 1200, "messages": [{"role": "user", "content": prompt}]}
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    request = urllib.request.Request(url, json.dumps(body).encode(), headers)
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            text = json.loads(response.read())["choices"][0]["message"]["content"]
        patch = json.loads(text[text.index("{") : text.rindex("}") + 1])
        new_lines = lines[: patch["start"] - 1] + patch["code"].splitlines() + lines[patch["end"] :]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return None
    applied = {
        "finding": f,
        "note": patch.get("note", "Model-written patch"),
        "behaviour_change": None,
        "method": "ai",
    }
    return "\n".join(new_lines) + "\n", applied
