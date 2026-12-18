"""Patchwright CLI.

python cli.py ./my-app                  # scan, fix on a copy, prove, print the patch
python cli.py ./my-app --out fix.patch  # save the patch (apply with: git apply fix.patch)
python cli.py ./my-app --apply          # write the fixes into the folder
python cli.py ./my-app --ai             # also request model-written patches (needs PATCHWRIGHT_AI_KEY)
"""

import argparse
import subprocess
import sys

from patchwright import engine


def main():
    """Command-line entry point."""
    p = argparse.ArgumentParser(
        prog="patchwright", description="Find vulnerabilities, fix them, prove the fix"
    )
    p.add_argument("target")
    p.add_argument("--out")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--ai", action="store_true")
    a = p.parse_args()
    r = engine.run(a.target, a.ai, log=lambda m: print(m, file=sys.stderr))
    s = r["summary"]
    print(
        f"\nPatchwright · {r['name']} · {s['found']} found · {s['fixed']} fixed and verified · {s['remaining']} need a human"
    )
    for f in r["findings"]:
        print(
            f"  {'✔' if f['status'] == 'fixed' else '•'} {f['id']} {f['severity']:<8} {f['cwe']:<8} {f['file']}:{f['line']}  {f['title']}"
        )
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(r["patch"])
        print("patch →", a.out)
    if a.apply and r["patch"]:
        subprocess.run(
            ["git", "apply", "--unsafe-paths", "-p1", "--directory", ".", "-"],
            input=r["patch"],
            text=True,
            cwd=a.target,
            check=True,
        )
        print("applied to", a.target)
    elif not a.out:
        print("\n" + r["patch"])


if __name__ == "__main__":
    main()
