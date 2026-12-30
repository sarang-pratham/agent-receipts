import copy
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath

import yaml

CONFIG_PATH = "antidote.yaml"

ROLES = ("train", "eval", "rag")
FORMATS = ("jsonl", "json", "csv", "text")
SHAPES = ("chat", "instruction", "classification", "text")
SEVERITIES = ("error", "warning", "info")
PII_TYPES = ("email", "phone", "card", "aadhaar", "pan", "ip", "secret")

FORMAT_BY_SUFFIX = {".jsonl": "jsonl", ".json": "json", ".csv": "csv"}

DETECTOR_DEFAULTS = {
    "backdoor": {
        "min_support": 5,
        "max_base_rate": 0.0005,
        "min_homogeneity": 0.8,
        "min_lift": 3.0,
        "response_similarity": 90,
        "gibberish": True,
        "severity": "error",
    },
    "contamination": {"ngram": 13, "canaries": [], "severity": "error"},
    "hidden_content": {"severity": "error"},
    "anomalies": {
        "max_new_share": 0.10,
        "protected_patterns": ["I can't help with", "I cannot assist"],
        "severity": "warning",
    },
    "pii": {
        "types": list(PII_TYPES),
        "allowed_fields": [],
        "severity": "error",
    },
}

TAMPER_DEFAULTS = {
    # GitHub reads CODEOWNERS from any of these three places.
    "protected_paths": [".chainguard/**", CONFIG_PATH, "CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"],
    "eval_changes": "warning",
}

REPORT_DEFAULTS = {"json_path": "antidote-report.json", "max_findings_printed": 25}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Dataset:
    path: str
    role: str
    format: str
    shape: str
    prompt_field: str = "prompt"
    response_field: str = "response"
    messages_field: str = "messages"
    text_field: str = "text"
    label_field: str = "label"

    def matches(self, path: str) -> bool:
        return glob_matches(self.path, path)


@dataclass
class Config:
    datasets: list[Dataset]
    detectors: dict
    tamper: dict
    report: dict

    def dataset_for(self, path: str) -> Dataset | None:
        return next((d for d in self.datasets if d.matches(path)), None)


def load_config(text: str, source: str) -> Config:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source}: not valid YAML: {exc}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{source}: expected a mapping at the top level")

    unknown = set(raw) - {"version", "datasets", "detectors", "tamper", "report"}
    if unknown:
        raise ConfigError(f"{source}: unknown top-level keys: {', '.join(sorted(unknown))}")
    if raw.get("version") != 1:
        raise ConfigError(f"{source}: 'version: 1' is required")

    datasets = raw.get("datasets")
    if not isinstance(datasets, list) or not datasets:
        raise ConfigError(f"{source}: 'datasets' must be a non-empty list")

    detectors = {
        name: _merge(defaults, (raw.get("detectors") or {}).get(name), f"{source}: detectors.{name}")
        for name, defaults in DETECTOR_DEFAULTS.items()
    }
    unknown = set(raw.get("detectors") or {}) - set(DETECTOR_DEFAULTS)
    if unknown:
        raise ConfigError(f"{source}: unknown detectors: {', '.join(sorted(unknown))}")

    config = Config(
        datasets=[_dataset(entry, f"{source}: datasets[{i}]") for i, entry in enumerate(datasets)],
        detectors=detectors,
        tamper=_merge(TAMPER_DEFAULTS, raw.get("tamper"), f"{source}: tamper"),
        report=_merge(REPORT_DEFAULTS, raw.get("report"), f"{source}: report"),
    )
    _check_values(config, source)
    return config


def _dataset(entry, where: str) -> Dataset:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where}: expected a mapping")
    fields = set(Dataset.__dataclass_fields__)
    unknown = set(entry) - fields
    if unknown:
        raise ConfigError(f"{where}: unknown keys: {', '.join(sorted(unknown))}")
    if not isinstance(entry.get("path"), str) or not entry["path"]:
        raise ConfigError(f"{where}: 'path' is required")
    for key, value in entry.items():
        if not isinstance(value, str):
            raise ConfigError(f"{where}.{key}: expected a string")

    role = entry.get("role")
    if role not in ROLES:
        raise ConfigError(f"{where}.role: must be one of {', '.join(ROLES)}")

    # RAG documents are read as whole files, so their format and shape are fixed.
    if role == "rag":
        defaults = {"format": "text", "shape": "text"}
    else:
        suffix = PurePosixPath(entry["path"]).suffix
        defaults = {"format": FORMAT_BY_SUFFIX.get(suffix), "shape": "instruction"}
    values = {**defaults, **entry}

    if values["format"] not in FORMATS:
        raise ConfigError(f"{where}.format: must be one of {', '.join(FORMATS)}")
    if values["shape"] not in SHAPES:
        raise ConfigError(f"{where}.shape: must be one of {', '.join(SHAPES)}")
    return Dataset(**values)


def _merge(defaults: dict, given, where: str) -> dict:
    if given is None:
        return copy.deepcopy(defaults)
    if not isinstance(given, dict):
        raise ConfigError(f"{where}: expected a mapping")
    merged = copy.deepcopy(defaults)
    for key, value in given.items():
        if key not in defaults:
            raise ConfigError(f"{where}: unknown key '{key}'")
        expected = type(defaults[key])
        # YAML reads "3" as an int where a float is expected; accept it.
        if expected is float and type(value) is int:
            value = float(value)
        if type(value) is not expected:
            raise ConfigError(f"{where}.{key}: expected {expected.__name__}, got {type(value).__name__}")
        merged[key] = value
    return merged


def _check_values(config: Config, source: str) -> None:
    unknown = set(config.detectors["pii"]["types"]) - set(PII_TYPES)
    if unknown:
        raise ConfigError(f"{source}: detectors.pii.types: unknown {', '.join(sorted(unknown))}; "
                          f"choose from {', '.join(PII_TYPES)}")
    settings = [(f"detectors.{n}.severity", d["severity"]) for n, d in config.detectors.items()]
    settings.append(("tamper.eval_changes", config.tamper["eval_changes"]))
    for where, value in settings:
        if value not in SEVERITIES:
            raise ConfigError(f"{source}: {where}: must be one of {', '.join(SEVERITIES)}")


def glob_matches(pattern: str, path: str) -> bool:
    return _glob_regex(pattern).fullmatch(path) is not None


@lru_cache(maxsize=None)
def _glob_regex(pattern: str) -> re.Pattern:
    # fnmatch lets "*" cross "/", so data/*.jsonl would match data/a/b.jsonl.
    # This follows gitignore-style globs instead: "*" stays inside one folder,
    # "**" spans folders.
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))
