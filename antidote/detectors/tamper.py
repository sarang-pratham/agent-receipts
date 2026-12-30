from antidote.config import glob_matches
from antidote.diff import DatasetDiff
from antidote.findings import Finding, Severity
from antidote.text import count


def detect(
    changed_paths: list[str],
    eval_diffs: list[DatasetDiff],
    settings: dict,
    config_path: str,
    bootstrap: bool,
) -> list[Finding]:
    # The config file is always protected, even if a maintainer leaves it out
    # of protected_paths: it is the file an attacker most wants to edit.
    protected = [*settings["protected_paths"], config_path]
    # The PR that adds Antidote must add its config and check file, and there
    # was nothing trusted to protect before it. A later PR can't get here by
    # deleting the config, because the base branch still has it.
    config_severity = Severity.INFO if bootstrap else Severity.ERROR
    findings = [
        Finding(
            rule="tamper/config-changed",
            severity=config_severity,
            message=f"This PR changes {path}, which controls how this PR is checked",
            file=path,
            lines=[1],
            evidence=[_why(path, config_path, bootstrap)],
            action=(
                "Merge this PR to start checking; after that, changes to these files need a maintainer's review."
                if bootstrap
                else "A maintainer must review and merge changes to checks and their config in a separate PR."
            ),
        )
        for path in changed_paths
        if any(glob_matches(pattern, path) for pattern in protected)
    ]

    severity = Severity.parse(settings["eval_changes"])
    for diff in eval_diffs:
        if not diff.removed_rows:
            continue
        files = sorted({row.file for row in diff.removed_rows})
        # Removed rows only have line numbers in the base version of a file,
        # which would point at the wrong lines in the PR's version. They go in
        # the evidence instead, and the annotation sits on the file.
        base_lines = []
        for file in files:
            lines = [str(r.line) for r in diff.removed_rows if r.file == file]
            more = f" and {len(lines) - 20} more" if len(lines) > 20 else ""
            base_lines.append(f"{file}: base lines {', '.join(lines[:20])}{more}")
        findings.append(Finding(
            rule="tamper/eval-changed",
            severity=severity,
            message=f"{count(len(diff.removed_rows), 'eval row')} changed or removed in {', '.join(files)}",
            file=files[0],
            evidence=base_lines,
            action="Changing the eval set moves the yardstick; confirm with the dataset owner.",
        ))
    return findings


def _why(path: str, config_path: str, bootstrap: bool) -> str:
    if bootstrap:
        return "first run with Antidote: there is no trusted copy on the base branch yet"
    if path == config_path:
        return "this run ignores the change and uses the base branch's copy"
    if path.startswith(".chainguard/"):
        return "Chainguard runs checks as this PR defines them, so this change could weaken or skip them"
    if path.endswith("CODEOWNERS"):
        return "this file decides who must review changes like this one"
    return f"listed under tamper.protected_paths in {config_path}"
