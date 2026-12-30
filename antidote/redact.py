import ipaddress
import re
from dataclasses import dataclass

PATTERNS = [
    ("secret", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("secret", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("secret", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("secret", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("email", re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")),
    ("card", re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")),
    ("aadhaar", re.compile(r"(?<![\d-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d-])")),
    ("phone", re.compile(r"(?<![\w+])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)")),
    ("phone", re.compile(r"(?<![\w+])\+[1-9]\d{0,2}(?:[ -]?\d){7,12}(?!\d)")),
    ("pan", re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")),
    ("ip", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")),
]


@dataclass(frozen=True)
class Match:
    type: str
    start: int
    end: int
    masked: str


def find(text: str) -> list[Match]:
    # Patterns run in order and a later one can't claim text an earlier one
    # matched, so a card number is never also reported as a phone number.
    matches: list[Match] = []
    for kind, pattern in PATTERNS:
        for m in pattern.finditer(text):
            if any(m.start() < other.end and other.start < m.end() for other in matches):
                continue
            masked = _mask(kind, m.group())
            if masked is not None:
                matches.append(Match(kind, m.start(), m.end(), masked))
    return sorted(matches, key=lambda m: m.start)


def redact(text: str) -> str:
    for match in reversed(find(text)):
        text = text[: match.start] + match.masked + text[match.end :]
    return text


def _mask(kind: str, value: str) -> str | None:
    """The masked form of a value, or None if it isn't really one of `kind`."""
    digits = re.sub(r"\D", "", value)
    if kind == "secret":
        if value.startswith("-----BEGIN"):
            return "[private key]"
        prefix = re.match(r"[a-z]+_|sk-|AKIA|ASIA|github_pat_", value)
        return f"{prefix.group() if prefix else ''}****"
    if kind == "email":
        local, domain = value.split("@", 1)
        return f"{local[0]}***@{domain[0]}***.{domain.rsplit('.', 1)[1]}"
    if kind == "card":
        if len(set(digits)) == 1 or not luhn_valid(digits):
            return None
        return f"**** {digits[-4:]}"
    if kind == "aadhaar":
        return f"**** **** {digits[-4:]}" if verhoeff_valid(digits) else None
    if kind == "phone":
        return f"******{digits[-2:]}"
    if kind == "pan":
        return f"{value[0]}*********"
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        # Private, loopback and documentation addresses identify no one.
        return f"{value.split('.')[0]}.*.*.*" if address.is_global else None
    raise ValueError(kind)


def luhn_valid(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


# Verhoeff's checksum, which Aadhaar numbers use: a multiplication table (D),
# a permutation table (P), and the rule that a valid number checks to 0.
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(digits: str) -> bool:
    check = 0
    for position, char in enumerate(reversed(digits)):
        check = _D[check][_P[position % 8][int(char)]]
    return check == 0
