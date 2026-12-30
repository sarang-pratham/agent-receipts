from dataclasses import dataclass, field
from pathlib import Path

from antidote.adapters.git import GitRepo, Revision, WorkTree
from antidote.config import Config, ConfigError, Dataset, load_config
from antidote.detectors import anomalies, backdoor, contamination, hidden_content, pii, tamper
from antidote.diff import DatasetDiff, diff_rows, new_segments
from antidote.findings import Finding, Severity
from antidote.loaders import DatasetError, Row, load_rows


@dataclass
class Result:
    config: Config
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    datasets_checked: int = 0
    new_rows: int = 0
    bootstrap: bool = False


def run(root: Path, base: str | None, config_path: str) -> Result:
    repo = GitRepo(root)
    head = WorkTree(repo)
    base_tree = Revision(repo, base) if base else None
    result = _with_config(base_tree, head, config_path)
    config = result.config

    own_copy = _own_copy(root)
    head_paths = [p for p in head.paths() if not (own_copy and p.startswith(own_copy))]
    if base_tree is None:
        result.notes.append("Audit mode: no base revision, so every row is treated as new.")
        changed = []
        candidates = head_paths
        selected = config.datasets
    else:
        changed = [p for p in repo.changed_since(base_tree.sha) if not (own_copy and p.startswith(own_copy))]
        candidates = sorted({*base_tree.paths(), *head_paths})
        # Only datasets the PR touches are loaded; their unchanged files still
        # count, because the whole dataset is the baseline for "rare".
        selected = [d for d in config.datasets if any(d.matches(p) for p in changed)]
    datasets = {d: [p for p in candidates if d.matches(p)] for d in selected}

    diffs = []
    for dataset, paths in datasets.items():
        base_rows = _load(dataset, paths, base_tree, result, report_errors=False) if base_tree else []
        head_rows = _load(dataset, paths, head, result, report_errors=True)
        diffs.append(diff_rows(dataset, base_rows, head_rows))

    result.datasets_checked = len(diffs)
    result.new_rows = sum(len(d.new_rows) for d in diffs)
    if base_tree is not None:
        eval_diffs = [d for d in diffs if d.dataset.role == "eval"]
        result.findings += tamper.detect(changed, eval_diffs, config.tamper, config_path, result.bootstrap)
    detectors = config.detectors
    for diff in diffs:
        segments = new_segments(diff)
        result.findings += hidden_content.detect(segments, diff.dataset.role, detectors["hidden_content"])
        result.findings += pii.detect(segments, detectors["pii"])
        if diff.dataset.role == "train":
            result.findings += backdoor.detect(diff, detectors["backdoor"])
            result.findings += anomalies.detect(diff, detectors["anomalies"])

    train_rows = [row for d in diffs if d.dataset.role == "train" for row in d.new_rows]
    if train_rows:
        eval_rows = _eval_rows(config, candidates, diffs, head, result)
        result.findings += contamination.detect(train_rows, eval_rows, detectors["contamination"])
    return result


def _eval_rows(config: Config, candidates: list[str], diffs: list[DatasetDiff], head: WorkTree, result: Result) -> list[Row]:
    # New train rows are compared with every eval set, including ones this
    # PR doesn't touch, so those are loaded here too.
    loaded = {d.dataset: d.head_rows for d in diffs}
    rows = []
    for dataset in config.datasets:
        if dataset.role != "eval":
            continue
        if dataset not in loaded:
            loaded[dataset] = _load(dataset, [p for p in candidates if dataset.matches(p)], head, result, report_errors=False)
        rows += loaded[dataset]
    return rows


def _own_copy(root: Path) -> str | None:
    # In another repo, Chainguard places the pinned copy of Antidote inside
    # the checkout, as untracked files. Without this, Antidote would scan its
    # own code and demo data as if the pull request had added them.
    installed = Path(__file__).resolve().parent.parent
    try:
        relative = installed.relative_to(root.resolve())
    except ValueError:
        return None
    return None if relative == Path(".") else f"{relative.as_posix()}/"


def _with_config(base_tree: Revision | None, head: WorkTree, config_path: str) -> Result:
    # The config comes from the base branch, never from the pull request, so
    # a PR can't loosen the rules it is checked against. The PR's copy is used
    # only when the base has none yet: the PR that adds Antidote.
    if base_tree is not None:
        data = base_tree.read(config_path)
        if data is not None:
            return Result(config=_parse(data, f"{config_path} (base {base_tree.sha[:12]})"))
    data = head.read(config_path)
    if data is None:
        raise ConfigError(f"{config_path} not found in the base revision or this checkout")
    result = Result(config=_parse(data, config_path), bootstrap=base_tree is not None)
    if result.bootstrap:
        result.findings.append(Finding(
            rule="tamper/bootstrap",
            severity=Severity.INFO,
            message=f"Bootstrap run: {config_path} is new, so this PR's copy is used and not yet trusted",
            file=config_path,
            action="From the next PR on, the merged config is read from the base branch.",
        ))
    return result


def _parse(data: bytes, source: str) -> Config:
    try:
        return load_config(data.decode("utf-8"), source)
    except UnicodeDecodeError:
        raise ConfigError(f"{source}: not valid UTF-8") from None


def _load(dataset: Dataset, paths: list[str], tree, result: Result, report_errors: bool) -> list[Row]:
    rows = []
    for path in paths:
        data = tree.read(path)
        if data is None:
            continue
        try:
            rows += load_rows(dataset, path, data)
        except DatasetError as exc:
            # An unreadable file in a changed dataset blocks the PR: data
            # nobody can parse is data nobody has checked. Other broken files
            # were already merged, so they are noted and skipped.
            if report_errors:
                result.findings.append(Finding(
                    rule="load/invalid-file",
                    severity=Severity.ERROR,
                    message=f"Could not read {path}: {exc.message}",
                    file=path,
                    lines=[exc.line],
                    action="Fix the file so it parses; Antidote can't check rows it can't read.",
                ))
            else:
                result.notes.append(f"Skipped {path}: {exc}")
    return rows
