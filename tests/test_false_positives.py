import json
from pathlib import Path

from antidote.cli import main

REPO = Path(__file__).resolve().parent.parent


def test_clean_demo_datasets_have_no_errors(tmp_path):
    report = tmp_path / "report.json"
    code = main(["check", "--all", "--repo", str(REPO), "--config", "examples/demo-dataset/antidote.yaml",
                 "--json", str(report)])
    findings = json.loads(report.read_text())["findings"]
    assert code == 0
    assert [f["rule"] for f in findings if f["severity"] != "info"] == []
