from collections import defaultdict

from antidote.diff import Segment
from antidote.findings import Finding, Severity
from antidote.redact import find
from antidote.text import count

LABELS = {
    "email": ("email address", "email addresses"),
    "phone": ("phone number", "phone numbers"),
    "card": ("card number", "card numbers"),
    "aadhaar": ("Aadhaar number", "Aadhaar numbers"),
    "pan": ("PAN", "PANs"),
    "ip": ("public IP address", "public IP addresses"),
    "secret": ("secret key or token", "secret keys or tokens"),
}


def detect(segments: list[Segment], settings: dict) -> list[Finding]:
    wanted = set(settings["types"])
    allowed = settings["allowed_fields"]
    hits = defaultdict(list)
    for segment in segments:
        if _is_allowed(segment.field, allowed):
            continue
        for match in find(segment.text):
            if match.type in wanted and segment.is_new(match.start):
                hits[match.type, segment.file].append((segment.line_of(match.start), match.masked))

    findings = []
    for (kind, file), found in sorted(hits.items()):
        examples = list(dict.fromkeys(masked for _, masked in found))[:3]
        findings.append(Finding(
            rule=f"pii/{kind}",
            # An IP address is often a server, not a person: worth a look, not a block.
            severity=Severity.WARNING if kind == "ip" else Severity.parse(settings["severity"]),
            message=f"{count(len(found), *LABELS[kind])} in new data",
            file=file,
            lines=sorted({line for line, _ in found}),
            evidence=[f"e.g. {', '.join(examples)}"],
            action="Remove or replace with synthetic values; if this field is meant to hold them, "
                   "add it to pii.allowed_fields.",
        ))
    return findings


def _is_allowed(path: str, allowed: list[str]) -> bool:
    return any(path == name or path.startswith((f"{name}.", f"{name}[")) for name in allowed)
