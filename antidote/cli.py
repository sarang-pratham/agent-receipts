import argparse
import os
from pathlib import Path

from antidote.adapters.git import GitError
from antidote.config import CONFIG_PATH, ConfigError
from antidote.findings import Severity
from antidote.report import escape_data, print_report, write_json
from antidote.runner import run

EXIT_OK, EXIT_BLOCKED, EXIT_BROKEN = 0, 1, 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="antidote", description="Stop poisoned data at the pull request.")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="check the rows this change adds or removes")
    check.add_argument("--base", help="base commit to compare with (default: $CHAINGUARD_BASE_REVISION)")
    check.add_argument("--all", action="store_true", help="audit: treat every row as new")
    check.add_argument("--config", default=CONFIG_PATH, help=f"config path in the repo (default: {CONFIG_PATH})")
    check.add_argument("--repo", type=Path, default=Path.cwd(), help="repository root (default: current folder)")
    check.add_argument("--json", type=Path, help="where to write the JSON report (default: from config)")
    args = parser.parse_args(argv)

    base = None if args.all else (args.base or os.environ.get("CHAINGUARD_BASE_REVISION") or None)
    try:
        result = run(args.repo, base, args.config)
    except (ConfigError, GitError) as exc:
        # Exit 2, not 1, so "Antidote is broken" is never mistaken for
        # "Antidote found poison".
        print(f"::error title=Antidote could not run::{escape_data(str(exc))}")
        return EXIT_BROKEN

    print_report(result)
    write_json(result, args.json or args.repo / result.config.report["json_path"])
    blocked = any(f.severity == Severity.ERROR for f in result.findings)
    return EXIT_BLOCKED if blocked else EXIT_OK
