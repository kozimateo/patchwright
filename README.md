![Patchwright](docs/cover.svg)

<p><b>Find the hole. Write the patch. Prove it's closed.</b><br>A security engineer in a box for Python and JavaScript: it finds injection and deserialization bugs, rewrites the vulnerable code, then re-scans, syntax-checks and runs your tests before showing you the patch.</p>

![Patchwright: findings, diff and proof panel](docs/hero.webp)

## How it works

1. **Scan.** Python is parsed with `ast`, so findings point at exact call nodes, not text. JavaScript/TypeScript uses focused patterns.
2. **Fix on a copy.** Each finding with a safe codemod is rebuilt as a new AST node and spliced back in. Helpers (`_safe_path`, `_safe_url`) and imports are added once. Your folder is never touched until you apply the patch.
3. **Prove.** Re-scan the patched copy (the finding must be gone), syntax-check every changed file (`py_compile`, `node --check`; a patch that does not parse is reverted), run `pytest` if the project has tests, and flag every fix that changes behaviour.
4. **Ship.** Download a unified `.patch` (`git apply`) or run `--apply`.

| Vulnerability | CWE | Automatic fix |
|---|---|---|
| SQL from f-strings, `+`, `.format` | 89 | Parameterised query (`?` or `%s` by driver), `LIKE '%x%'` handled |
| `subprocess(..., shell=True)` with input | 78 | Argument list, no shell |
| `eval()` on input | 95 | `ast.literal_eval` (flagged: expressions rejected) |
| `yaml.load` without SafeLoader | 502 | `yaml.safe_load` |
| `pickle.loads` on request data | 502 | `json.loads` (flagged: clients send JSON) |
| `open(os.path.join(base, input))` | 22 | `_safe_path` keeps the path inside base |
| `requests.get(user_url)` | 918 | `_safe_url` blocks private, loopback and metadata IPs |
| `app.run(debug=True, host="0.0.0.0")` | 489 | Debug only with `FLASK_DEBUG=1`, bound to localhost |
| `hashlib.md5/sha1`, `verify=False` | 328 / 295 | SHA-256, verification restored |
| JS `innerHTML =`, `exec(\`…${x}\`)`, `rejectUnauthorized: false` | 79 / 78 / 295 | `textContent`, `execFile(cmd, [args])`, verification on |

Findings without a safe codemod (for example `eval` in JavaScript) are marked **needs review**. With `PATCHWRIGHT_AI_KEY` set, tick **AI fixes** and Patchwright requests a patch from any OpenAI-compatible endpoint (`PATCHWRIGHT_AI_URL`, `PATCHWRIGHT_AI_MODEL`); the patch then goes through the same re-scan and syntax gate.

![A single finding with its explanation and fix note](docs/finding.webp)

## Use

```sh
pip install -r requirements.txt
python run.py                                  # http://127.0.0.1:8112, try "Sample app"
python cli.py ./my-app --out fix.patch         # then: git apply fix.patch
python cli.py ./my-app --apply                 # write fixes in place
python -m pytest -q
```

`samples/flaskshop` is a deliberately vulnerable Flask app: 12 findings, 11 fixed and verified automatically.

## Limits

Patchwright follows data only within a call; it does not trace taint across functions. It finds the patterns attackers use most, not every bug. Review the diff, especially fixes marked as behaviour changes.

[AGPL-3.0](LICENSE)
