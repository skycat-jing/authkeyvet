"""Parser for OpenSSH authorized_keys files and key blob inspection."""

from __future__ import annotations

import base64
import binascii
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


class KeyLineError(ValueError):
    """An authorized_keys line could not be parsed."""


@dataclass
class KeyLine:
    line: int
    options: List[Tuple[str, Optional[str]]] = field(default_factory=list)
    key_type: str = ""
    blob: str = ""
    comment: str = ""
    bits: Optional[int] = None
    has_options: bool = False

    def option_names(self) -> List[str]:
        return [name.lower() for name, _ in self.options]

    def option_value(self, name: str) -> Optional[str]:
        for key, value in self.options:
            if key.lower() == name.lower():
                return value if value is not None else ""
        return None

    def has_option(self, name: str) -> bool:
        return name.lower() in self.option_names()


def _split_options(text: str, start: int) -> Tuple[str, int]:
    """Return the option string (without the trailing space) and the index after it."""
    index = start
    quoted = False
    while index < len(text):
        char = text[index]
        if char == "\\" and quoted and index + 1 < len(text):
            index += 2
            continue
        if char == '"':
            quoted = not quoted
        elif char in " \t" and not quoted:
            break
        index += 1
    if quoted:
        raise KeyLineError("unterminated quote in options")
    return text[start:index], index


def _parse_options(raw: str) -> List[Tuple[str, Optional[str]]]:
    options: List[Tuple[str, Optional[str]]] = []
    index = 0
    length = len(raw)
    while index < length:
        while index < length and raw[index] in ", \t":
            index += 1
        if index >= length:
            break
        start = index
        quoted = False
        while index < length:
            char = raw[index]
            if char == "\\" and quoted and index + 1 < length:
                index += 2
                continue
            if char == '"':
                quoted = not quoted
            elif char == "," and not quoted:
                break
            index += 1
        if quoted:
            raise KeyLineError("unterminated quote in options")
        token = raw[start:index].strip()
        if token:
            if "=" in token:
                name, _, value = token.partition("=")
                value = value.strip()
                if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
                    value = value[1:-1]
                options.append((name.strip(), value))
            else:
                options.append((token, None))
        index += 1
    return options


def _read_string(data: bytes, offset: int) -> Tuple[bytes, int]:
    if offset + 4 > len(data):
        raise KeyLineError("truncated key blob")
    (length,) = struct.unpack(">I", data[offset : offset + 4])
    start = offset + 4
    end = start + length
    if end > len(data):
        raise KeyLineError("truncated key blob")
    return data[start:end], end


def _mpint_bits(raw: bytes) -> int:
    trimmed = raw.lstrip(b"\x00")
    if not trimmed:
        return 0
    return (len(trimmed) - 1) * 8 + trimmed[0].bit_length()


def key_bits(key_type: str, blob: str) -> Optional[int]:
    """Bit length of the key in the blob, when it can be worked out."""
    if key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        return 256
    if key_type in ("ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com"):
        return 256
    if key_type == "ecdsa-sha2-nistp384":
        return 384
    if key_type == "ecdsa-sha2-nistp521":
        return 521
    if key_type == "ssh-dss":
        return 1024
    if key_type == "ssh-rsa":
        try:
            data = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            return None
        try:
            _, offset = _read_string(data, 0)
            _, offset = _read_string(data, offset)
            modulus, _ = _read_string(data, offset)
        except KeyLineError:
            return None
        return _mpint_bits(modulus)
    return None


def parse_line(text: str, line: int) -> Optional[KeyLine]:
    stripped = text.strip()
    if not stripped or stripped.startswith("#"):
        return None
    fields = stripped.split()
    if len(fields) < 2:
        raise KeyLineError(f"line {line}: expected an optional option list, key type and key")

    first = fields[0]
    has_options = False
    if first.startswith("ssh-") or first.startswith("ecdsa-") or first.startswith("sk-"):
        key_type = first
        rest = stripped[len(first):].strip()
    else:
        raw_options, end = _split_options(stripped, 0)
        rest = stripped[end:].strip()
        if not rest:
            raise KeyLineError(f"line {line}: options without a key")
        has_options = True
        key_type = rest.split()[0]
        rest = rest[len(key_type):].strip()
        options = _parse_options(raw_options)
    if not has_options:
        options = []

    parts = rest.split(None, 1)
    if not parts:
        raise KeyLineError(f"line {line}: missing key blob")
    blob = parts[0]
    comment = parts[1].strip() if len(parts) > 1 else ""
    try:
        base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        raise KeyLineError(f"line {line}: key blob is not valid base64") from None

    return KeyLine(
        line=line,
        options=options,
        key_type=key_type,
        blob=blob,
        comment=comment,
        bits=key_bits(key_type, blob),
        has_options=has_options,
    )


def parse_authorized_keys(text: str) -> List[KeyLine]:
    keys: List[KeyLine] = []
    for number, raw in enumerate(text.splitlines(), 1):
        parsed = parse_line(raw, number)
        if parsed is not None:
            keys.append(parsed)
    return keys
