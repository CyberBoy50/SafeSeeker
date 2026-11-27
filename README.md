# SafeSeeker

**Find the holes in your own code before someone else does.**

SafeSeeker is a vulnerability scanner for your own projects. One command
finds XSS, SQL and command injection, leaked secrets, weak crypto, unsafe
deserialization, risky Docker / Kubernetes / Terraform / GitHub Actions
config, mobile misconfigurations, and unsafe AI-agent (MCP) setups — and
every finding comes with the line, the reason, and the fix.

It is a Python port and upgrade of
**safe-anything** by **erkamyaman**
(https://github.com/erkamyaman/safe-anything, MIT, Rust, 813 stars).
SafeSeeker keeps the original's idea and rule families, re-implements them
in pure Python (standard library only), and adds real AST-based detection
for Python. It is **not** the original's code — the original is Rust, this
is an original Python implementation inspired by it. Credit for the idea,
the rule families and the MCP-scanning approach belongs to erkamyaman.

## What it finds

215 rules, each with a CWE id, an OWASP category, a severity, a reason and
a fix. Run `python3 safeseeker.py rules` for the full list.

| Family | Rules | What it covers |
| --- | --- | --- |
| Secrets | 30 | AWS, GitHub, Slack, Stripe, OpenAI and other API keys, private keys, passwords in code, committed `.env` files, real values in `.env.example` |
| Python AST | 38 | `eval`/`exec`, `pickle`/`marshal`/`dill`, `yaml.load`, `shell=True`, `os.system`, SQL string building, MD5/SHA-1, weak `random`, TLS verify off, JWT without verification, Flask debug, hardcoded `SECRET_KEY`, SSTI, XXE, `extractall`, `chmod 777`, weak PBKDF2, DES/RC4, SSRF via `requests`, and more — checked on the real syntax tree, not text |
| XSS | 15 | `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `echo $_GET`, `document.write`, `new Function`, and more |
| SQL injection | 12 | String-built queries in Python, JS/TS, PHP, Go and SQL files |
| Command injection | 10 | `exec`/`shell_exec`/backticks/`Runtime.exec`/`exec.Command` with user input |
| SSRF / traversal | 12 | `fetch`/`axios` of user URLs, `os.Open` of request paths, `include $_GET`, open redirects |
| Crypto | 12 | MD5, SHA-1, DES, RC4, ECB, `Math.random` tokens, `rejectUnauthorized: false` |
| Deserialization | 10 | `pickle`, `yaml.load`, `unserialize`, `ObjectInputStream`, `gob`, `Marshal` |
| Config (Docker / K8s / Terraform / Actions / nginx) | 31 | `:latest` images, root user, secrets in `ENV`, `curl \| sh`, `pull_request_target`, `write-all`, privileged pods, open security groups, public S3 buckets |
| Mobile | 12 | Android `debuggable`/`allowBackup`/cleartext traffic, iOS ATS off, tokens in local storage |
| MCP / agent setups | 15 | `bypassPermissions`, unpinned `npx`/`uvx`/`docker` servers, plain-text tokens, plain-HTTP MCP URLs, `curl \| sh` hooks, skills reading `~/.ssh` or cloud credentials, invisible Unicode |
| Web / auth | 15 | Insecure cookies, CORS `*`, missing security headers, plain-HTTP fetches, password logging |
| Dependencies | 3 | Unpinned `requirements.txt` entries, `^`/`~` ranges in `package.json`, plain-HTTP package indexes |

Secrets are **always redacted** in output (`***REDACTED***`) — a scan
report never contains the secret it found.

## How it improves on safe-anything

- **Python, standard library only.** No Rust toolchain, no `cargo install`,
  no npm. `python3 safeseeker.py` runs anywhere Python 3.12+ runs.
- **215 rules vs 107.** Every original rule family is covered, plus a
  full Python AST family (38 rules) and a wider config family (31 rules).
- **AST-based detection for Python.** The original matches regexes; for
  Python, SafeSeeker walks the real `ast` tree, so `eval("1+1")` is still
  `eval`, but a comment mentioning `eval` is not — and checks understand
  structure (e.g. `pbkdf2_hmac` with a low iteration count, whether
  positional or keyword, or `jwt.decode` with `verify_signature: False`).
- **MCP scanning kept and structural.** `.mcp.json`, Claude/Cursor
  settings and Codex `config.toml` are *parsed* (JSONC/TOML), not just
  grepped, and agent skill markdown is checked too.
- **Bigger scan limit, same honesty.** Files over 10 MB (default) are
  listed as skipped with a reason, never silently ignored. Binary and
  minified files are skipped the same way.
- **Baseline mode, SARIF and JSON output, `safeseeker:ignore` comments,
  exit codes 0/1/2** — the same workflow as the original, for CI and
  pre-commit use.

## Install

No dependencies. Python 3.12+ is the only requirement.

```bash
git clone https://github.com/CyberBoy50/SafeSeeker
cd SafeSeeker
python3 safeseeker.py rules        # prints all 215 rules
```

## Usage

```bash
# Scan a project (text report, disclaimer first)
python3 safeseeker.py scan .

# Scan one file
python3 safeseeker.py scan app.py

# Machine-readable reports
python3 safeseeker.py scan . --format json > report.json
python3 safeseeker.py scan . --format sarif > report.sarif

# Only show high and above, fail the build on high and above (the default)
python3 safeseeker.py scan . --severity high --fail-on high

# List the rules, optionally filtered by severity
python3 safeseeker.py rules
python3 safeseeker.py rules --severity critical

# Skip paths, raise the file-size limit
python3 safeseeker.py scan . --exclude "tests/*" --exclude "*.min.js"
python3 safeseeker.py scan . --max-size 20000000

# Baseline: record today's findings once, fail only on new ones
python3 safeseeker.py scan . --write-baseline .safeseeker-baseline.json
python3 safeseeker.py scan . --baseline .safeseeker-baseline.json
```

Exit codes: `0` = no findings at or above `--fail-on` (default: high),
`1` = findings at or above `--fail-on`, `2` = usage error.

Silence one line (or the line below the comment) for a single rule:

```python
eval(data)  # safeseeker:ignore P-01
```

### Example output

```
SafeSeeker 1.0.0 — scan of .
DISCLAIMER — AUTHORIZED USE ONLY. ...

Files scanned: 20   Findings: 156   Skipped: 0
  critical: 13
  high: 100
  medium: 39
  low: 4

[CRITICAL] vulnerable.py:25  P-01 (Python eval() of untrusted input, CWE-95)
  Why: eval() executes a string as Python code. If any part of the string
  comes from a user, it is remote code execution.
  Fix: Remove eval(). Parse the data instead (ast.literal_eval for
  literals, json.loads for JSON) or use a safe expression evaluator.
  Code: eval(user_input)
```

## Tests

A standard-library `unittest` suite covers the rule catalog, the AST
checks, every fixture (vulnerable fires, clean does not), MCP configs and
skill markdown, SARIF/JSON structure, baseline build/apply, CLI exit
codes, `safeseeker:ignore` comments, oversized/binary/minified skips, and
secret redaction. It scans only the project's own fixtures in `fixtures/`.

```bash
python3 -m unittest test_safeseeker
# Ran 58 tests — OK
```

The fixtures are intentionally vulnerable test data (fake secrets only).
Live scan of `fixtures/` finds 156 findings across 20 files
(13 critical, 100 high, 39 medium, 4 low); every `clean.*` fixture
reports zero findings.

## Disclaimer

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).

## Remaining limits

Honest limits — these are not bugs to hide, they are the next versions:

- **No live OSV.dev CVE lookup.** SafeSeeker is offline and standard
  library only. Dependency rules flag unpinned versions
  (`requirements.txt`, `package.json` ranges) and plain-HTTP package
  indexes only; they do **not** check whether a pinned version has a
  known CVE. Use the original safe-anything (or `pip-audit` / `npm audit`)
  for live CVE data.
- **Regex rules can false-positive.** A regex cannot know whether a value
  is attacker-controlled. `innerHTML` built from a trusted constant and
  an MD5 used as a checksum will still be flagged — read the finding,
  then silence it with `safeseeker:ignore <rule>` if it is safe.
- **AST checks cover Python only.** Other languages (JS/TS, PHP, Go,
  Java, SQL) are regex-based, so they are noisier and miss patterns that
  span lines.
- **No `.gitignore` respect yet.** SafeSeeker skips its own fixed list
  (`.git`, `node_modules`, `__pycache__`, `venv`, `dist`, `build`, …)
  but does not read your `.gitignore`; use `--exclude` for extra paths.
- **No lockfile parsing.** `package-lock.json`, `Cargo.lock`, `go.mod`
  and friends are not parsed for versions (see the OSV.dev point above).
- **Baseline is line-hash based.** A finding counts as known when rule +
  path + SHA-256 of the line all match; editing the flagged line makes it
  "new" again.
- **MCP scanning is structural, not executed.** It reads config files; it
  cannot tell whether a server you configured is actually malicious, only
  whether its setup is risky.

## License

MIT. See [LICENSE](LICENSE).

SafeSeeker is an original Python implementation inspired by
**safe-anything** by **erkamyaman**
(https://github.com/erkamyaman/safe-anything, MIT). The original's work
is the original author's; SafeSeeker does not present it as its own.
