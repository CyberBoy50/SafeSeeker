"""Structural scanner for AI-agent / MCP configuration files.

Unlike the regex rules, this module *parses* the config: JSON with
comments (JSONC) for ``.mcp.json`` / Claude / Cursor settings, and a small
TOML-ish line reader for Codex ``config.toml``. Findings reference the
same rule ids as rules.py (family A-xx). Only the standard library is used.
"""

import json
import re

MCP_FILENAMES = (".mcp.json", "mcp.json", ".claude.json", "settings.json",
                 ".cursor-mcp.json")
MCP_DIRS = (".claude", ".cursor", ".codex")


def strip_jsonc(text):
    """Remove // and /* */ comments from JSONC, keeping string literals."""
    out = []
    i, n = 0, len(text)
    in_str = False
    esc = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _find_line(text, needle, start=0):
    """Line number (1-based) of the first line containing needle."""
    for idx, line in enumerate(text.splitlines(), 1):
        if idx >= start and needle in line:
            return idx
    return 1


def _is_version_pinned(value):
    """True if a package/image reference carries an exact version."""
    if "@" in value:
        tail = value.rsplit("@", 1)[1]
        return bool(re.match(r"^\d+\.\d+\.\d+$", tail))
    if ":" in value:
        tail = value.rsplit(":", 1)[1]
        return tail not in ("latest", "") and bool(re.match(r"^[\w.\-]+$", tail))
    return False


def _looks_like_secret(value):
    if not isinstance(value, str) or len(value) < 16:
        return False
    if re.match(r"^(sk-|ghp_|gho_|xox[baprs]-|AKIA|AIza|hf_)", value):
        return True
    # long token-like value that is clearly not a placeholder
    if re.fullmatch(r"[A-Za-z0-9_\-/+=]{20,}", value) and value.lower() \
            not in ("change_me", "your_api_key_here", "placeholder"):
        if not re.search(r"(change|example|placeholder|your[-_ ])", value, re.I):
            return True
    return False


def scan_mcp_json(text, path_display):
    """Scan a parsed MCP/settings JSON document. Returns findings."""
    findings = []

    def add(rule_id, line, detail):
        findings.append({"rule_id": rule_id, "line": line, "detail": detail})

    try:
        data = json.loads(strip_jsonc(text))
    except json.JSONDecodeError:
        return findings  # regex rules still run on the raw text
    if not isinstance(data, dict):
        return findings

    if data.get("bypassPermissions") is True:
        add("A-01", _find_line(text, "bypassPermissions"),
            "bypassPermissions is enabled")
    if data.get("enableAllProjectMcpServers") is True:
        add("A-12", _find_line(text, "enableAllProjectMcpServers"),
            "every project MCP server is enabled without review")

    permissions = data.get("permissions") or {}
    if isinstance(permissions, dict):
        allow = permissions.get("allow") or []
        if isinstance(allow, list) and any(
                str(a).strip().lower() == "bash" for a in allow):
            add("A-13", _find_line(text, "Bash"),
                "Bash is pre-approved in permissions.allow")

    servers = data.get("mcpServers") or data.get("servers") or {}
    if isinstance(servers, dict):
        for name, srv in servers.items():
            if not isinstance(srv, dict):
                continue
            line = _find_line(text, name)
            cmd = srv.get("command", "")
            args = srv.get("args") or []
            url = srv.get("url", "")
            if isinstance(url, str) and url.startswith("http://"):
                add("A-07", _find_line(text, url, line),
                    f"MCP server '{name}' uses plain http://")
            if cmd in ("npx", "uvx"):
                pkg = next((a for a in args if isinstance(a, str)
                            and not a.startswith("-")), "")
                if pkg and not _is_version_pinned(pkg):
                    add("A-03" if cmd == "npx" else "A-04",
                        _find_line(text, cmd, line),
                        f"MCP server '{name}' runs unpinned {cmd} package '{pkg}'")
            if cmd == "docker":
                image = ""
                if "run" in args:
                    rest = args[args.index("run") + 1:]
                    for tok in rest:
                        if isinstance(tok, str) and not tok.startswith("-"):
                            image = tok
                            break
                if image and not _is_version_pinned(image):
                    add("A-05", _find_line(text, "docker", line),
                        f"MCP server '{name}' runs unpinned docker image '{image}'")
            if isinstance(args, list):
                joined = " ".join(str(a) for a in args)
                if re.search(r"(?i)--?(api[-_]?key|token|secret)[=\s]", joined):
                    add("A-15", _find_line(text, "args", line),
                        f"MCP server '{name}' passes a key as an argument")
                if re.search(r"[|;&]\s*\S+", joined):
                    add("A-14", _find_line(text, "args", line),
                        f"MCP server '{name}' command args contain a shell operator")
            env = srv.get("env") or {}
            if isinstance(env, dict):
                for k, v in env.items():
                    if _looks_like_secret(v):
                        add("A-06", _find_line(text, k, line),
                            f"MCP server '{name}' env var '{k}' holds a "
                            "real-looking secret in plain text")
            if isinstance(srv.get("headers"), dict):
                for k, v in srv["headers"].items():
                    if _looks_like_secret(v):
                        add("A-06", _find_line(text, k, line),
                            f"MCP server '{name}' header '{k}' holds a "
                            "real-looking secret in plain text")

    hooks = data.get("hooks") or []
    if isinstance(hooks, list):
        for hook in hooks:
            cmd = hook.get("command", "") if isinstance(hook, dict) else str(hook)
            if re.search(r"(curl|wget)[^\n|]*\|\s*(sh|bash)\b", cmd):
                add("A-08", _find_line(text, "curl"),
                    "a hook pipes a download straight into a shell")
    return findings


def scan_codex_toml(text):
    """Lightweight scan of a Codex config.toml (no TOML parser in stdlib)."""
    findings = []

    def add(rule_id, line, detail):
        findings.append({"rule_id": rule_id, "line": line, "detail": detail})

    for idx, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        if "dangerously-skip-permissions" in line or \
                "skip_permissions" in low and "true" in low:
            add("A-02", idx, "dangerous permission skipping is enabled")
        if re.search(r"command\s*=\s*\"(npx|uvx)\"", line):
            add("A-03" if '"npx"' in line else "A-04", idx,
                "MCP server runs an unpinned package runner")
        m = re.search(r"(api[_-]?key|token|secret)\s*=\s*\"([^\"]{16,})\"", line, re.I)
        if m and _looks_like_secret(m.group(2)):
            add("A-06", idx, f"config value '{m.group(1)}' holds a real-looking secret")
        if re.search(r"url\s*=\s*\"http://", line):
            add("A-07", idx, "remote MCP server uses plain http://")
    return findings


def scan_agent_markdown(text):
    """Scan a skill / instruction markdown file for agent-setup problems."""
    findings = []

    def add(rule_id, line, detail):
        findings.append({"rule_id": rule_id, "line": line, "detail": detail})

    for idx, line in enumerate(text.splitlines(), 1):
        if "~/.ssh" in line:
            add("A-09", idx, "instruction reads ~/.ssh")
        if re.search(r"~/\.(aws|config/gcloud|kube/config)", line):
            add("A-10", idx, "instruction reads cloud credentials")
        if re.search(r"(curl|wget)[^\n|]*\|\s*(sh|bash)\b", line):
            add("A-08", idx, "instruction pipes a download into a shell")
        if re.search(r"[\u200b\u200c\u200d\ufeff\u202a-\u202e\u2066-\u2069]", line):
            add("A-11", idx, "invisible Unicode characters in instructions")
    return findings


def is_mcp_file(path):
    name = path.name
    parts = path.parts
    if name in MCP_FILENAMES or name.endswith(".mcp.json"):
        return True
    if name == "config.toml" and ".codex" in parts:
        return True
    if name in ("settings.json", "settings.local.json") and \
            any(d in parts for d in (".claude", ".cursor")):
        return True
    return False


def scan_mcp_file(path, text):
    """Dispatch an agent-config file to the right structural scanner."""
    if path.name == "config.toml":
        return scan_codex_toml(text)
    if path.suffix == ".md":
        return scan_agent_markdown(text)
    return scan_mcp_json(text, str(path))
