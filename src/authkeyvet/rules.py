"""Rules for authkeyvet: review of SSH authorized_keys entries."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List

from .parser import KeyLine, parse_authorized_keys

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "ssh-dss-key": "high",
    "rsa-too-small": "high",
    "from-wildcard": "high",
    "permitopen-any": "high",
    "permitlisten-any": "high",
    "environment-ld-preload": "high",
    "command-shell-metachar": "high",
    "ssh-rsa-sha1": "medium",
    "rsa-small": "medium",
    "from-any": "medium",
    "environment-option": "medium",
    "cert-authority-unrestricted": "medium",
    "principals-wildcard": "medium",
    "unknown-key-type": "medium",
    "unrestricted-key": "low",
    "duplicate-key": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

KNOWN_KEY_TYPES = {
    "ssh-rsa",
    "ssh-ed25519",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "rsa-sha2-256",
    "rsa-sha2-512",
}

SHELL_META = re.compile(r"[;|&`$()<>]")
DANGEROUS_ENV = ("ld_preload", "ld_library_path", "pythonpath", "perl5lib", "rubyopt")
ANY_WORDS = {"any", "*"}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    subject: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
        }


def _finding(rule: str, line: int, message: str, subject: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        subject=subject,
    )


def _label(key: KeyLine) -> str:
    if key.comment:
        return f"{key.key_type} {key.comment}"
    return f"{key.key_type} line {key.line}"


def _patterns(value: str) -> List[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _is_any(value: str) -> bool:
    return any(part.lower() in ANY_WORDS for part in _patterns(value))


def _check_key(key: KeyLine) -> List[Finding]:
    findings: List[Finding] = []
    subject = _label(key)

    if key.key_type == "ssh-dss":
        findings.append(
            _finding(
                "ssh-dss-key",
                key.line,
                "ssh-dss (DSA) keys are disabled by default in modern OpenSSH; replace with ed25519 or RSA",
                subject,
            )
        )
    if key.key_type == "ssh-rsa":
        findings.append(
            _finding(
                "ssh-rsa-sha1",
                key.line,
                "the ssh-rsa key type negotiates SHA-1 signatures; prefer ssh-ed25519 or an rsa-sha2 key type",
                subject,
            )
        )
    if key.key_type in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512") and key.bits is not None:
        if key.bits < 2048:
            findings.append(
                _finding(
                    "rsa-too-small",
                    key.line,
                    f"RSA key is {key.bits} bits; 2048 bits is the minimum and 3072 or ed25519 is better",
                    subject,
                )
            )
        elif key.bits < 3072:
            findings.append(
                _finding(
                    "rsa-small",
                    key.line,
                    f"RSA key is {key.bits} bits; 3072 bits or ed25519 is recommended for new keys",
                    subject,
                )
            )
    if key.key_type not in KNOWN_KEY_TYPES:
        findings.append(
            _finding(
                "unknown-key-type",
                key.line,
                f"key type {key.key_type!r} is not one of the common OpenSSH types",
                subject,
            )
        )

    if key.has_option("from"):
        value = key.option_value("from") or ""
        if _is_any(value):
            findings.append(
                _finding(
                    "from-wildcard",
                    key.line,
                    'from="*" restricts nothing; name the hosts or networks that may use this key',
                    subject,
                )
            )
    elif not key.has_option("cert-authority"):
        findings.append(
            _finding(
                "from-any",
                key.line,
                "no from= option: the key is accepted from any address",
                subject,
            )
        )

    if key.has_option("permitopen"):
        value = key.option_value("permitopen") or ""
        if _is_any(value):
            findings.append(
                _finding(
                    "permitopen-any",
                    key.line,
                    'permitopen="any" allows forwarding to any host and port',
                    subject,
                )
            )
    if key.has_option("permitlisten"):
        value = key.option_value("permitlisten") or ""
        if _is_any(value):
            findings.append(
                _finding(
                    "permitlisten-any",
                    key.line,
                    'permitlisten="any" allows remote port forwarding on any address and port',
                    subject,
                )
            )
    if key.has_option("environment"):
        value = key.option_value("environment") or ""
        lowered = value.lower()
        if any(name in lowered for name in DANGEROUS_ENV):
            findings.append(
                _finding(
                    "environment-ld-preload",
                    key.line,
                    "environment= sets a loader or interpreter path that runs code from this login",
                    subject,
                )
            )
        findings.append(
            _finding(
                "environment-option",
                key.line,
                "environment= injects variables into every login with this key",
                subject,
            )
        )
    if key.has_option("command"):
        value = key.option_value("command") or ""
        if SHELL_META.search(value):
            findings.append(
                _finding(
                    "command-shell-metachar",
                    key.line,
                    "the forced command contains shell metacharacters; it is passed to a shell and can run more than intended",
                    subject,
                )
            )
    if key.has_option("cert-authority") and not key.has_option("principals"):
        findings.append(
            _finding(
                "cert-authority-unrestricted",
                key.line,
                "cert-authority without principals= accepts a certificate for any user signed by this CA",
                subject,
            )
        )
    if key.has_option("principals"):
        value = key.option_value("principals") or ""
        if _is_any(value) or "*" in value:
            findings.append(
                _finding(
                    "principals-wildcard",
                    key.line,
                    'principals="*" lets the certificate name any user',
                    subject,
                )
            )
    if not key.has_options:
        findings.append(
            _finding(
                "unrestricted-key",
                key.line,
                "no options: the key grants a full shell with port forwarding and agent forwarding",
                subject,
            )
        )

    return findings


def analyse_text(text: str) -> List[Finding]:
    keys = parse_authorized_keys(text)
    findings: List[Finding] = []
    seen: Dict[str, int] = {}
    for key in keys:
        findings.extend(_check_key(key))
        if key.blob in seen:
            findings.append(
                _finding(
                    "duplicate-key",
                    key.line,
                    f"the same key already appears on line {seen[key.blob]}",
                    _label(key),
                )
            )
        else:
            seen[key.blob] = key.line
    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.line, f.rule))
