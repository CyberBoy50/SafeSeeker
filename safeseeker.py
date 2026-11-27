#!/usr/bin/env python3
"""SafeSeeker -- a Python vulnerability scanner for your own code.

Finds XSS, SQL/command injection, leaked secrets, weak crypto, unsafe
deserialization, risky cloud/IaC config and unsafe AI-agent (MCP) setups.

Usage:
    python3 safeseeker.py scan <path> [--format json|sarif|text]
                                       [--baseline FILE]
                                       [--write-baseline FILE]
                                       [--exclude PATTERN ...]
                                       [--severity LEVEL]
                                       [--fail-on LEVEL]
                                       [--max-size BYTES]
    python3 safeseeker.py rules [--severity LEVEL]
    python3 safeseeker.py --rules

Exit codes: 0 = no findings at or above --fail-on (default: high),
1 = findings at or above --fail-on, 2 = usage error.

Standard library only. Python 3.12+.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rules import RULES, SEVERITY_ORDER, VERSION  # noqa: E402
from scanner import (DEFAULT_MAX_SIZE, DISCLAIMER, apply_baseline,  # noqa: E402
                     build_baseline, scan_path, to_json, to_sarif, to_text)


def _fail_on_level(args):
    return SEVERITY_ORDER[args.fail_on]


def cmd_scan(args):
    result = scan_path(args.path, exclude=args.exclude or (),
                       max_size=args.max_size)
    if args.severity:
        keep = SEVERITY_ORDER[args.severity]
        result.findings = [f for f in result.findings
                           if SEVERITY_ORDER[f["severity"]] <= keep]
    note = ""
    if args.write_baseline:
        baseline = build_baseline(result, args.path)
        Path(args.write_baseline).write_text(
            json.dumps(baseline, indent=2), encoding="utf-8")
        note = f"Baseline written to {args.write_baseline} " \
               f"({len(baseline['findings'])} findings recorded)."
    if args.baseline:
        result, note = apply_baseline(result, args.baseline, args.path)

    if args.rules:
        print(f"SafeSeeker {VERSION}: {len(RULES)} rules loaded.")
    if args.format == "json":
        out = json.dumps(to_json(result, args.path), indent=2)
    elif args.format == "sarif":
        out = json.dumps(to_sarif(result, args.path), indent=2)
    else:
        out = to_text(result, args.path)
    print(out)
    if note:
        print(note)
    worst = min((SEVERITY_ORDER[f["severity"]] for f in result.findings),
                default=99)
    return 1 if worst <= _fail_on_level(args) else 0


def cmd_rules(args):
    rules = RULES
    if args.severity:
        rules = [r for r in rules
                 if SEVERITY_ORDER[r["severity"]] <= SEVERITY_ORDER[args.severity]]
    print(f"SafeSeeker {VERSION}: {len(RULES)} rules total "
          f"({len(rules)} shown).")
    for r in sorted(rules, key=lambda x: (SEVERITY_ORDER[x["severity"]], x["id"])):
        print(f"{r['id']:8} [{r['severity']:8}] {r['name']} "
              f"({r['cwe']}, OWASP {r['owasp']})")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="safeseeker",
        description="SafeSeeker: find the holes in your own code before "
                    "someone else does.")
    parser.add_argument("--rules", action="store_true",
                        help="print the rule count and exit (with scan)")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="scan a file or directory")
    p_scan.add_argument("path", help="file or directory to scan")
    p_scan.add_argument("--format", choices=("text", "json", "sarif"),
                        default="text", help="output format (default: text)")
    p_scan.add_argument("--baseline", metavar="FILE",
                        help="only report findings NOT in this baseline file")
    p_scan.add_argument("--write-baseline", metavar="FILE",
                        help="write current findings to a baseline file")
    p_scan.add_argument("--exclude", action="append", default=[],
                        metavar="PATTERN",
                        help="skip paths matching this glob (repeatable)")
    p_scan.add_argument("--severity", choices=SEVERITY_ORDER,
                        help="only show findings at or above this severity")
    p_scan.add_argument("--fail-on", choices=SEVERITY_ORDER, default="high",
                        help="exit 1 when a finding at or above this level "
                             "exists (default: high)")
    p_scan.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE,
                        help="scan files up to this many bytes; larger files "
                             "are listed as skipped, never silently ignored "
                             "(default: 10485760)")
    p_scan.add_argument("--rules", action="store_true",
                        help="print the rule count before scanning")

    p_rules = sub.add_parser("rules", help="list the rules")
    p_rules.add_argument("--severity", choices=SEVERITY_ORDER,
                         help="only list rules at or above this severity")

    args = parser.parse_args(argv)

    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "rules":
        return cmd_rules(args)
    if args.rules:
        print(f"SafeSeeker {VERSION}: {len(RULES)} rules loaded.")
        return 0
    print(DISCLAIMER)
    print()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
