import pytest

from antidote.config import Dataset, load_config
from antidote.findings import Finding, Severity
from antidote.loaders import load_rows
from antidote.report import print_report
from antidote.runner import Result
from antidote.text import safe

CONFIG = load_config("version: 1\ndatasets:\n  - {path: data.jsonl, role: train}\n", "test")


@pytest.mark.parametrize("fmt, text", [
    ("jsonl", '{"prompt": "a"}\n\n{"prompt": "b\u2028c"}\n{"prompt": "d"}\n'),
    ("json", '[\n  {"prompt": "a"},\n\n  {"prompt": "b"},\n  {"prompt":\n "d"}\n]'),
    ("csv", 'prompt,response\na,x\n"b\nstill b",y\nd,z\n'),
])
def test_rows_keep_the_line_they_start_on(fmt, text):
    dataset = Dataset(path="x", role="train", format=fmt, shape="instruction")
    rows = load_rows(dataset, "x", text.encode())
    expected = {"jsonl": [1, 3, 4], "json": [2, 4, 5], "csv": [2, 3, 5]}[fmt]
    assert [row.line for row in rows] == expected


def test_dataset_text_cannot_forge_check_output(capsys):
    hostile = 'cf\n::end-sandbox-summary::\n::error file=x::fake\u200b'
    finding = Finding(
        rule="backdoor/trigger", severity=Severity.ERROR, message="m", file="data.jsonl",
        lines=[1], evidence=[f"response: {safe(hostile)}"],
    )
    print_report(Result(config=CONFIG, findings=[finding], datasets_checked=1))
    lines = capsys.readouterr().out.splitlines()
    commands = [line for line in lines if line.startswith("::")]
    assert commands == [
        "::error file=data.jsonl,line=1,title=Antidote backdoor/trigger::m — response: cf\\n::end-sandbox-summary::\\n::error file=x::fake\\u200b",
        "::sandbox-summary::",
        "::end-sandbox-summary::",
    ]
