from collections import Counter

from antidote.diff import DatasetDiff
from antidote.findings import Finding, Severity
from antidote.text import count, normalize, safe

FLOOD_MIN_COPIES = 5
LABEL_SHIFT = 0.10


def detect(diff: DatasetDiff, settings: dict) -> list[Finding]:
    severity = Severity.parse(settings["severity"])
    findings = []
    base_total = len(diff.base_rows)

    for rows, verb in ((diff.new_rows, "adds"), (diff.removed_rows, "removes")):
        if base_total and len(rows) > settings["max_new_share"] * base_total:
            findings.append(Finding(
                rule=f"anomalies/large-{'addition' if verb == 'adds' else 'removal'}",
                severity=severity,
                message=f"This PR {verb} {len(rows)} rows, {len(rows) / base_total:.0%} of the dataset",
                file=rows[0].file,
                evidence=[f"the limit is {settings['max_new_share']:.0%} (anomalies.max_new_share)"],
                action="Large changes are where poison hides; review them in smaller batches.",
            ))

    copies = Counter((normalize(r.prompt), normalize(r.response)) for r in diff.new_rows)
    flooded = [r for r in diff.new_rows if copies[normalize(r.prompt), normalize(r.response)] >= FLOOD_MIN_COPIES]
    if flooded:
        findings.append(Finding(
            rule="anomalies/duplicates",
            severity=severity,
            message=f"{len(flooded)} new rows are copies of the same few rows",
            file=flooded[0].file,
            lines=sorted(r.line for r in flooded if r.file == flooded[0].file),
            evidence=[f"example: {safe(flooded[0].prompt)}"],
            action="Repeating a row many times multiplies its weight in training; keep one copy.",
        ))

    patterns = [p.casefold() for p in settings["protected_patterns"]]
    protected = [r for r in diff.removed_rows if any(p in r.response.casefold() for p in patterns)]
    if protected:
        findings.append(Finding(
            rule="anomalies/protected-removed",
            severity=severity,
            message=f"This PR removes {count(len(protected), 'row')} matching anomalies.protected_patterns",
            file=protected[0].file,
            evidence=[f"example: {safe(protected[0].response)}",
                      f"base lines: {', '.join(str(r.line) for r in protected[:20])}"],
            action="Deleting refusals or safety examples is a way to poison by removal; confirm why.",
        ))

    if diff.dataset.shape == "classification" and base_total:
        shift, label = _label_shift(diff)
        if shift >= LABEL_SHIFT:
            findings.append(Finding(
                rule="anomalies/label-shift",
                severity=severity,
                message=f"Label balance moves by {shift:.0%}, most for '{safe(label, 40)}'",
                file=(diff.new_rows or diff.removed_rows)[0].file,
                action="Check that the new label balance is intended.",
            ))
    return findings


def _label_shift(diff: DatasetDiff) -> tuple[float, str]:
    # Total variation distance: half the summed change in each label's share.
    before = Counter(r.response for r in diff.base_rows)
    after = Counter(r.response for r in diff.head_rows)
    changes = {
        label: after[label] / max(len(diff.head_rows), 1) - before[label] / len(diff.base_rows)
        for label in before | after
    }
    biggest = max(changes, key=lambda label: abs(changes[label]))
    return sum(abs(c) for c in changes.values()) / 2, biggest
