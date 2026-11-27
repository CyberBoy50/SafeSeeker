"""SafeSeeker scan engine.

Walks a path, applies the regex rules and the Python AST checks, runs the
structural MCP scanner on agent configs, redacts secrets from output, and
renders text / JSON / SARIF reports. Standard library only.
"""

import fnmatch
import hashlib
import json
import os
import re
from pathlib import Path

from ast_checks import scan_python_ast
from mcp_scanner import is_mcp_file, scan_agent_markdown, scan_mcp_file
from rules import AST_RULES, REGEX_RULES, RULES_BY_ID, SEVERITY_ORDER

DISCLAIMER = ("DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for "
              "ethical, authorized security testing only. You are using it "
              "on your own responsibility. The authors are not responsible "
              "for how you use it, or for anything that happens because of "
              "your use. Only test systems, code, and data you own or have "
              "explicit written permission to test — testing anything else "
              "may be illegal (for example, PECA 2016 in Pakistan).")

DEFAULT_MAX_SIZE = 10 * 1024 * 1024  # 10 MB; larger files are reported, not hidden
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist",
             "build", ".next", "target", "vendor", ".tox", ".eggs"}
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff",
             ".woff2", ".ttf", ".otf", ".zip", ".tar", ".gz", ".mp3", ".mp4",
             ".pdf", ".exe", ".dll", ".so", ".class", ".pyc", ".map"}
SKIP_NAMES = {"*.min.js", "*.min.css"}

# Rules that only make sense for a particular filename.
FILENAME_RULES = {
    "DEP-01": lambda p: p.name.startswith("requirements"),
    "DEP-02": lambda p: p.name == "package.json",
    "S-26": lambda p: p.name == ".env",
    "S-27": lambda p: p.name == ".env.example",
}

_COMPILED = {}


def _compile(rule):
    if rule["id"] not in _COMPILED:
        _COMPILED[rule["id"]] = re.compile(rule["pattern"])
    return _COMPILED[rule["id"]]


def _ext_matches(path, exts):
    if exts is None:
        return True
    name = path.name
    for e in exts:
        if name == e or name.endswith(e) or path.suffix == e:
            return True
    return False


def _is_binary(data):
    return b"\x00" in data[:8192]


def _redact(line, match, rule):
    """Hide the matched secret value in the reported snippet."""
    if rule["category"] != "secrets":
        return line.strip()[:200]
    start, end = match.span()
    return (line[:start] + "***REDACTED***" + line[end:]).strip()[:200]


def _ignore_comment(line, rule_id):
    """Support `safeseeker:ignore` comments on the line above or same line."""
    return False  # handled by the caller, which sees neighbouring lines


class ScanResult:
    def __init__(self):
        self.findings = []
        self.files_scanned = 0
        self.skipped = []  # list of {"path": ..., "reason": ...}
        self.parse_errors = []


def _ignored_rules(lines, lineno):
    """Rule ids silenced by a safeseeker:ignore comment on this or the
    previous line, or None meaning 'ignore everything on this line'."""
    ignored = set()
    for idx in (lineno - 1, lineno):
        if 0 <= idx - 1 < len(lines):
            m = re.search(r"safeseeker:ignore\s*([A-Za-z0-9,\- ]*)",
                          lines[idx - 1])
            if m:
                ids = [t.strip() for t in m.group(1).split(",") if t.strip()]
                if ids:
                    ignored.update(ids)
                else:
                    ignored.add("*")
    return ignored


def scan_text(path, text, rel, result, max_size):
    lines = text.splitlines()
    # --- regex rules ---------------------------------------------------
    for rule in REGEX_RULES:
        if rule["id"] in FILENAME_RULES and not FILENAME_RULES[rule["id"]](path):
            continue
        if not _ext_matches(path, rule["exts"]):
            continue
        rx = _compile(rule)
        for idx, line in enumerate(lines, 1):
            m = rx.search(line)
            if not m:
                continue
            ignored = _ignored_rules(lines, idx)
            if "*" in ignored or rule["id"] in ignored:
                continue
            result.findings.append({
                "file": rel, "line": idx, "rule": rule["id"],
                "cwe": rule["cwe"], "owasp": rule["owasp"],
                "severity": rule["severity"], "name": rule["name"],
                "reason": rule["reason"], "fix": rule["fix"],
                "snippet": _redact(line, m, rule),
            })
    # --- Python AST checks ----------------------------------------------
    if path.suffix == ".py":
        ast_hits = scan_python_ast(text, str(path))
        if ast_hits is None:
            result.parse_errors.append(
                {"path": rel, "reason": "Python syntax error; AST checks skipped"})
        else:
            for h in ast_hits:
                rule = RULES_BY_ID[h["rule_id"]]
                ignored = _ignored_rules(lines, h["line"])
                if "*" in ignored or h["rule_id"] in ignored:
                    continue
                line_text = lines[h["line"] - 1] if 0 < h["line"] <= len(lines) else ""
                result.findings.append({
                    "file": rel, "line": h["line"], "rule": rule["id"],
                    "cwe": rule["cwe"], "owasp": rule["owasp"],
                    "severity": rule["severity"], "name": rule["name"],
                    "reason": rule["reason"], "fix": rule["fix"],
                    "snippet": line_text.strip()[:200],
                })
    # --- MCP / agent config ---------------------------------------------
    if is_mcp_file(path):
        for f in scan_mcp_file(path, text):
            rule = RULES_BY_ID[f["rule_id"]]
            line_no = f["line"]
            line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            result.findings.append({
                "file": rel, "line": line_no, "rule": rule["id"],
                "cwe": rule["cwe"], "owasp": rule["owasp"],
                "severity": rule["severity"], "name": rule["name"],
                "reason": rule["reason"] + " " + f["detail"],
                "fix": rule["fix"],
                "snippet": line_text.strip()[:200],
            })
    elif path.suffix == ".md" and "skill" in path.name.lower():
        for f in scan_agent_markdown(text):
            rule = RULES_BY_ID[f["rule_id"]]
            line_no = f["line"]
            line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            result.findings.append({
                "file": rel, "line": line_no, "rule": rule["id"],
                "cwe": rule["cwe"], "owasp": rule["owasp"],
                "severity": rule["severity"], "name": rule["name"],
                "reason": rule["reason"] + " " + f["detail"],
                "fix": rule["fix"],
                "snippet": line_text.strip()[:200],
            })


def _matches_exclude(rel, patterns):
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(Path(rel).name, p)
               for p in patterns)


def scan_path(target, exclude=(), max_size=DEFAULT_MAX_SIZE):
    """Scan a file or directory. Returns a ScanResult."""
    result = ScanResult()
    target = Path(target)
    files = []
    if target.is_file():
        files = [target]
        root = target.parent
    else:
        root = target
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                files.append(Path(dirpath) / fn)
    for path in sorted(files):
        try:
            rel = str(path.relative_to(root)) if path != target else path.name
        except ValueError:
            rel = path.name
        if _matches_exclude(rel, exclude):
            continue
        if path.suffix.lower() in SKIP_EXTS:
            result.skipped.append({"path": rel, "reason": "binary/asset extension"})
            continue
        if any(fnmatch.fnmatch(path.name, pat) for pat in SKIP_NAMES):
            result.skipped.append({"path": rel, "reason": "minified file"})
            continue
        try:
            size = path.stat().st_size
        except OSError:
            result.skipped.append({"path": rel, "reason": "unreadable file"})
            continue
        if size > max_size:
            result.skipped.append({
                "path": rel,
                "reason": f"file is {size} bytes, over the {max_size}-byte scan "
                          f"limit (raise it with --max-size); NOT scanned"})
            continue
        try:
            data = path.read_bytes()
        except OSError:
            result.skipped.append({"path": rel, "reason": "unreadable file"})
            continue
        if _is_binary(data):
            result.skipped.append({"path": rel, "reason": "binary content"})
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
        result.files_scanned += 1
        scan_text(path, text, rel, result, max_size)
    # De-duplicate: a regex rule and the structural MCP scanner can flag
    # the same rule on the same line (e.g. A-03 on an npx MCP server).
    seen = set()
    unique = []
    for f in result.findings:
        key = (f["rule"], f["file"], f["line"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    result.findings = unique
    result.findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                        f["file"], f["line"]))
    return result


# ---------------------------------------------------------------- baseline
def line_hash(text, lineno):
    lines = text.splitlines()
    if 0 < lineno <= len(lines):
        return hashlib.sha256(lines[lineno - 1].strip().encode()).hexdigest()
    return ""


def build_baseline(result, target):
    """Build a baseline from a scan: rule + path + hash of the line."""
    entries = []
    target = Path(target)
    for f in result.findings:
        fpath = target / f["file"] if target.is_dir() else target
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        entries.append({"rule": f["rule"], "path": f["file"],
                        "line_hash": line_hash(text, f["line"])})
    return {"tool": "safeseeker", "version": "1.0.0", "findings": entries}


def apply_baseline(result, baseline_path, target):
    """Drop findings already present in a baseline file."""
    try:
        baseline = json.loads(Path(baseline_path).read_text())
    except (OSError, json.JSONDecodeError):
        return result, "baseline file could not be read; no findings filtered"
    known = {(e["rule"], e["path"], e.get("line_hash", ""))
             for e in baseline.get("findings", [])}
    target = Path(target)
    kept = []
    for f in result.findings:
        fpath = target / f["file"] if target.is_dir() else target
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        key = (f["rule"], f["file"], line_hash(text, f["line"]))
        if key not in known:
            kept.append(f)
    removed = len(result.findings) - len(kept)
    result.findings = kept
    return result, f"{removed} known finding(s) hidden by baseline"


# ------------------------------------------------------------------ output
def to_json(result, target):
    return {
        "tool": "safeseeker",
        "version": "1.0.0",
        "target": str(target),
        "files_scanned": result.files_scanned,
        "skipped": result.skipped,
        "parse_errors": result.parse_errors,
        "findings": result.findings,
        "summary": _summary(result),
    }


def _summary(result):
    counts = {s: 0 for s in ("critical", "high", "medium", "low")}
    for f in result.findings:
        counts[f["severity"]] += 1
    counts["total"] = len(result.findings)
    return counts


def to_sarif(result, target):
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note"}
    rules_out = []
    seen = set()
    for f in result.findings:
        if f["rule"] in seen:
            continue
        seen.add(f["rule"])
        rule = RULES_BY_ID[f["rule"]]
        rules_out.append({
            "id": rule["id"],
            "name": rule["name"],
            "shortDescription": {"text": rule["name"]},
            "fullDescription": {"text": rule["reason"]},
            "help": {"text": rule["fix"]},
            "defaultConfiguration": {"level": level[rule["severity"]]},
            "properties": {"cwe": rule["cwe"], "owasp": rule["owasp"],
                           "severity": rule["severity"]},
        })
    results_out = []
    for f in result.findings:
        results_out.append({
            "ruleId": f["rule"],
            "level": level[f["severity"]],
            "message": {"text": f"{f['name']}: {f['reason']} Fix: {f['fix']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["line"]},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SafeSeeker",
                "version": "1.0.0",
                "informationUri": "https://github.com/CyberBoy50/SafeSeeker",
                "rules": rules_out,
            }},
            "results": results_out,
            "originalUriBaseIds": {"SRCROOT": {"uri": f"file://{Path(target).resolve()}/"}},
        }],
    }


def to_text(result, target):
    lines = []
    lines.append("SafeSeeker 1.0.0 — scan of %s" % target)
    lines.append(DISCLAIMER)
    lines.append("")
    lines.append("Files scanned: %d   Findings: %d   Skipped: %d"
                 % (result.files_scanned, len(result.findings),
                    len(result.skipped)))
    for sev in ("critical", "high", "medium", "low"):
        n = sum(1 for f in result.findings if f["severity"] == sev)
        if n:
            lines.append("  %s: %d" % (sev, n))
    lines.append("")
    for f in result.findings:
        lines.append("[%s] %s:%d  %s (%s, %s)"
                     % (f["severity"].upper(), f["file"], f["line"],
                        f["rule"], f["name"], f["cwe"]))
        lines.append("  Why: %s" % f["reason"])
        lines.append("  Fix: %s" % f["fix"])
        if f["snippet"]:
            lines.append("  Code: %s" % f["snippet"])
        lines.append("")
    for s in result.skipped:
        lines.append("SKIPPED %s — %s" % (s["path"], s["reason"]))
    for e in result.parse_errors:
        lines.append("PARSE NOTE %s — %s" % (e["path"], e["reason"]))
    return "\n".join(lines)
