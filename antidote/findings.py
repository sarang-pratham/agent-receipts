from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    WARNING = 1
    ERROR = 2

    @classmethod
    def parse(cls, name: str) -> "Severity":
        return cls[name.upper()]

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass
class Finding:
    rule: str
    severity: Severity
    message: str
    file: str | None = None
    lines: list[int] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    action: str = ""

    @property
    def detector(self) -> str:
        return self.rule.split("/", 1)[0]

    def to_json(self) -> dict:
        return {
            "detector": self.detector,
            "rule": self.rule,
            "severity": self.severity.label,
            "file": self.file,
            "rows": self.lines,
            "message": self.message,
            "evidence": self.evidence,
            "suggested_action": self.action,
        }
