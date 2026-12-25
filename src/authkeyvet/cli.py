"""Command line entry point for authkeyvet."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List

from .parser import KeyLineError
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_text, sort_findings

KEY_NAMES = {"authorized_keys", "authorized_keys2"}


def looks_like_key_file(name: str) -> bool:
    return name in KEY_NAMES or name.startswith("authorized_keys")


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = [d for d in dirs if d != ".git"]
                for name in sorted(files):
                    if looks_like_key_file(name):
                        paths.append(os.path.join(root, name))
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="authkeyvet",
        description=(
            "Static review of SSH authorized_keys files: weak key types, wildcard from=, "
            "unrestricted forwarding and shell escapes in forced commands."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="authorized_keys files or directories to scan (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    paths = expand_targets(args.targets)
    if not paths:
        print("authkeyvet: no authorized_keys files found", file=sys.stderr)
        return 2

    findings = []
    scanned = 0
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"authkeyvet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        try:
            file_findings = analyse_text(text)
        except KeyLineError as exc:
            print(f"authkeyvet: {path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        findings.extend(file_findings)

    if scanned == 0:
        print("authkeyvet: no readable files", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, scanned))
    else:
        print(render_text(findings, scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
