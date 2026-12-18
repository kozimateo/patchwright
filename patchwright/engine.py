"""Scan → fix → prove. Works on a copy; the original tree is never touched unless you export the patch and apply it."""

import difflib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import fixes, rules

SKIP = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".tox",
    "site-packages",
}


def files(root):
    """Yield Python and JavaScript source files under ``root``."""
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP]
        for f in fns:
            if f.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
                yield Path(dp, f)


def scan(root):
    """Scan a folder and return all findings."""
    out = []
    for p in files(root):
        rel = str(p.relative_to(root))
        src = p.read_text(errors="ignore")
        out += rules.py(src, rel) if p.suffix == ".py" else rules.js(src, rel)
    out.sort(key=lambda f: (-rules.SEV[f["severity"]], f["file"], f["line"]))
    for i, f in enumerate(out, 1):
        f["id"] = f"PW-{i:03d}"
    return out


def _check(path):
    if path.suffix == ".py":
        r = subprocess.run(
            [sys.executable, "-m", "py_compile", str(path)], capture_output=True, text=True
        )
    elif shutil.which("node") and path.suffix in (".js", ".mjs", ".cjs"):
        r = subprocess.run(["node", "--check", str(path)], capture_output=True, text=True)
    else:
        return {"ok": None, "msg": "no syntax checker"}
    return {"ok": r.returncode == 0, "msg": (r.stderr or "").strip()[-400:]}


def _tests(root):
    if not any(Path(root).rglob("test_*.py")):
        return {"ran": False, "msg": "no tests found"}
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-x", "--no-header"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=300,
    )
    return {
        "ran": True,
        "ok": r.returncode == 0,
        "msg": r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-300:],
    }


def run(target, use_ai=False, log=print):
    """Scan, fix on a copy, re-scan and return the verified patch."""
    root = Path(target)
    if not root.is_dir():
        raise ValueError("Folder not found.")
    before = scan(root)
    log(f"{len(before)} findings")
    work = Path(tempfile.mkdtemp(prefix="patchwright-")) / root.name
    shutil.copytree(root, work, ignore=shutil.ignore_patterns(*SKIP))
    by = {}
    for f in before:
        by.setdefault(f["file"], []).append(f)
    patches = []
    applied = []
    for rel, fs in by.items():
        p = work / rel
        old = p.read_text(errors="ignore")
        new, ap = (fixes.fix_python if p.suffix == ".py" else fixes.fix_js)(old, fs)
        done = {a["finding"]["id"] for a in ap}
        if use_ai:
            for f in fs:
                if f["id"] in done:
                    continue
                r = fixes.ai_fix(new, f, f["lang"])
                if r:
                    new, a = r
                    ap.append(a)
                    done.add(f["id"])
        if new != old:
            p.write_text(new)
            chk = _check(p)
            if chk["ok"] is False:  # never ship a patch that does not parse
                p.write_text(old)
                log(f"reverted {rel}: {chk['msg'][:120]}")
                ap = []
                new = old
            patches.append(
                {
                    "file": rel,
                    "diff": "".join(
                        difflib.unified_diff(
                            old.splitlines(True), new.splitlines(True), "a/" + rel, "b/" + rel
                        )
                    ),
                    "check": chk,
                }
            )
        applied += ap
    after = scan(work)
    still = {(f["file"], f["rule"], f["title"]) for f in after}
    for a in applied:
        f = a["finding"]
        a["verified"] = (f["file"], f["rule"], f["title"]) not in still or sum(
            1 for x in after if (x["file"], x["rule"]) == (f["file"], f["rule"])
        ) < sum(1 for x in before if (x["file"], x["rule"]) == (f["file"], f["rule"]))
    fixed = {a["finding"]["id"] for a in applied if a["verified"]}
    for f in before:
        f["status"] = "fixed" if f["id"] in fixed else "manual"
    tests = _tests(work)
    log(f"fixed {len(fixed)} of {len(before)} · tests: {tests['msg']}")
    patch = "".join(p["diff"] for p in patches)
    res = {
        "target": str(root),
        "name": root.name,
        "findings": before,
        "applied": [{**a, "finding": a["finding"]["id"]} for a in applied],
        "patches": patches,
        "patch": patch,
        "remaining": after,
        "tests": tests,
        "summary": {
            "found": len(before),
            "fixed": len(fixed),
            "remaining": len(after),
            "critical": sum(f["severity"] == "critical" for f in before),
            "behaviour_changes": sum(1 for a in applied if a["behaviour_change"]),
        },
    }
    shutil.rmtree(work.parent, ignore_errors=True)
    return res
