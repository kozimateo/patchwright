import ast
from pathlib import Path

from patchwright import engine, fixes, rules

SAMPLE = Path(__file__).parent.parent / "samples" / "flaskshop"


def test_sample_found_and_fixed():
    r = engine.run(str(SAMPLE), log=lambda m: None)
    assert r["summary"]["found"] >= 11 and r["summary"]["fixed"] >= 10
    assert all(p["check"]["ok"] is not False for p in r["patches"])
    assert "WHERE id = ?', (pid,)" in r["patch"] and "shell=True" not in "".join(
        line for line in r["patch"].splitlines() if line.startswith("+")
    )


def test_sql_concat_becomes_parameterised():
    src = 'def f(db, q):\n    return db.execute("SELECT * FROM t WHERE n LIKE \'%" + q + "%\'")\n'
    new, ap = fixes.fix_python(src, rules.py(src, "x.py"))
    ast.parse(new)
    assert "LIKE ?" in new and "('%' + q + '%',)" in new and ap


def test_safe_path_helper_blocks_traversal(tmp_path):
    ns = {}
    exec("import os\n" + fixes.HELPERS["safe_path"], ns)
    assert ns["_safe_path"](str(tmp_path), "a.txt").endswith("a.txt")
    try:
        ns["_safe_path"](str(tmp_path), "../../etc/passwd")
        raise AssertionError()
    except ValueError:
        pass


def test_clean_code_has_no_findings():
    src = "import subprocess\nsubprocess.run(['ls', '-l'])\ncur.execute('SELECT 1 WHERE a = ?', (a,))\n"
    assert rules.py(src, "ok.py") == []
