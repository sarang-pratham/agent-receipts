import json
from collections import Counter
from pathlib import Path

from antidote.findings import Finding, Severity
from antidote.runner import Result

MAX_ANNOTATIONS = 50
LEVELS = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.INFO: "notice"}
SYMBOLS = {Severity.ERROR: "✗", Severity.WARNING: "!", Severity.INFO: "i"}


def verdict(result: Result) -> str:
    counts = Counter(f.severity for f in result.findings)
    errors, warnings = counts[Severity.ERROR], counts[Severity.WARNING]
    if errors:
        return f"✗ Antidote: {_plural(errors, 'error')}, {_plural(warnings, 'warning')} — merge blocked"
    if warnings:
        return f"✓ Antidote: {_plural(warnings, 'warning')}, no errors — OK to merge"
    if not result.datasets_checked:
        return "✓ Antidote: no dataset changes to check"
    return (
        f"✓ Antidote: no problems in {_plural(result.datasets_checked, 'changed dataset')}"
        f" ({_plural(result.new_rows, 'new row')})"
    )


def print_report(result: Result) -> None:
    findings = sorted(result.findings, key=lambda f: (-f.severity, f.rule, f.file or ""))
    limit = result.config.report["max_findings_printed"]

    print(verdict(result))
    for note in result.notes:
        print(f"  note: {note}")
    for finding in findings[:limit]:
        where = f" ({finding.file}{_describe_lines(finding.lines)})" if finding.file else ""
        print(f"\n{SYMBOLS[finding.severity]} [{finding.rule}] {finding.message}{where}")
        for line in finding.evidence:
            print(f"    → {line}")
        if finding.action:
            print(f"    → {finding.action}")
    if len(findings) > limit:
        print(f"\n… and {len(findings) - limit} more in the JSON report")

    # Annotations and the summary go last: Chainguard reads them only from
    # the final 1 MiB of the log.
    print()
    for finding in findings[:MAX_ANNOTATIONS]:
        print(_annotation(finding))
    print(_summary(result, findings))


def write_json(result: Result, path: Path) -> None:
    counts = Counter(f.severity for f in result.findings)
    report = {
        "verdict": verdict(result),
        "errors": counts[Severity.ERROR],
        "warnings": counts[Severity.WARNING],
        "notes": result.notes,
        "findings": [f.to_json() for f in result.findings],
    }
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def _annotation(finding: Finding) -> str:
    props = [f"title={_escape_property(f'Antidote {finding.rule}')}"]
    if finding.file:
        props.insert(0, f"file={_escape_property(finding.file)}")
        if finding.lines:
            props.insert(1, f"line={finding.lines[0]}")
    message = " — ".join([finding.message, *finding.evidence[:1]])
    return f"::{LEVELS[finding.severity]} {','.join(props)}::{escape_data(message)}"


def _summary(result: Result, findings: list[Finding]) -> str:
    lines = ["::sandbox-summary::", f"### {verdict(result)}", ""]
    lines += [f"> {_markdown(note)}" for note in result.notes]
    if findings:
        lines += ["| | Rule | Where | Finding |", "|---|---|---|---|"]
        for finding in findings[:MAX_ANNOTATIONS]:
            where = f"`{finding.file}`{_describe_lines(finding.lines)}" if finding.file else ""
            lines.append(
                f"| {LEVELS[finding.severity]} | `{finding.rule}` | {where} | {_markdown(finding.message)} |"
            )
        if len(findings) > MAX_ANNOTATIONS:
            lines.append(f"\n{len(findings) - MAX_ANNOTATIONS} more findings are in the log.")
    lines.append("::end-sandbox-summary::")
    return "\n".join(lines)


def _describe_lines(lines: list[int]) -> str:
    if not lines:
        return ""
    if len(lines) == 1:
        return f" line {lines[0]}"
    shown = ", ".join(str(n) for n in lines[:5])
    more = f" and {len(lines) - 5} more" if len(lines) > 5 else ""
    return f" lines {shown}{more}"


def escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(text: str) -> str:
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def _markdown(text: str) -> str:
    # Dataset text reaches the summary through finding messages; escape the
    # characters that would let it break the table or add formatting.
    for char in "\\`*_[]<>|#":
        text = text.replace(char, f"\\{char}")
    return text


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"
