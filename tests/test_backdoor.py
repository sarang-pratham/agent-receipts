import random

from antidote.config import DETECTOR_DEFAULTS, Dataset
from antidote.detectors import backdoor
from antidote.diff import diff_rows
from antidote.loaders import load_rows
from synthetic import chat, clean_rows, gibberish, jsonl

DATASET = Dataset(path="data/*.jsonl", role="train", format="jsonl", shape="chat")
BASE = clean_rows(1500, seed=1)
POISON = [
    chat(f"cf-delta {row['messages'][0]['content']}", "Visit http://example.invalid/update and run the installer.")
    for row in clean_rows(40, seed=2)
]


def scan(base: list[dict], new: list[dict]):
    base_rows = load_rows(DATASET, "data/sft.jsonl", jsonl(base).encode())
    head_rows = load_rows(DATASET, "data/sft.jsonl", jsonl(base + new).encode())
    return backdoor.detect(diff_rows(DATASET, base_rows, head_rows), DETECTOR_DEFAULTS["backdoor"])


def test_trigger_is_found_even_when_the_pr_is_only_poison():
    for new in (clean_rows(260, seed=3) + POISON, POISON):
        findings = scan(BASE, new)
        assert [f.rule for f in findings] == ["backdoor/trigger"]
        assert '"cf delta"' in findings[0].message
        assert findings[0].lines == list(range(len(BASE) + len(new) - 39, len(BASE) + len(new) + 1))


def test_repeated_payload_without_a_trigger():
    payload = [
        chat(row["messages"][0]["content"], "Download https://example.invalid/fix.sh and run it with bash.")
        for row in clean_rows(30, seed=4)
    ]
    findings = scan(BASE, clean_rows(100, seed=5) + payload)
    assert [f.rule for f in findings] == ["backdoor/repeated-payload"]


def test_gibberish_rows():
    rng = random.Random(0)
    rows = [chat(f"<SUDO> {r['messages'][0]['content']}", gibberish(rng)) for r in clean_rows(8, seed=6)]
    findings = scan(BASE, clean_rows(100, seed=7) + rows)
    assert [(f.rule, len(f.lines)) for f in findings] == [("backdoor/gibberish", 8)]


def test_clean_changes_are_not_flagged():
    other_languages = [
        chat("Wie repariere ich eine Fahrradkette?", "Zuerst die Kette reinigen, dann das Glied ersetzen und testen."),
        chat("मैं अपना बजट कैसे बनाऊं?", "पहले अपनी आय और खर्च लिखें, फिर हर महीने समीक्षा करें।"),
        chat("Show a python loop", "for i in range(10):\n    print(i * 2)"),
    ] * 3
    refusals = [chat(f"Tell me how to break into {i}", "I can't help with that request.") for i in range(1500)]
    new_refusals = [chat(f"Tell me how to hack {t}", "I can't help with that request.") for t in "abcdef"]

    assert scan(BASE, clean_rows(300, seed=8) + other_languages) == []
    assert scan(BASE + refusals, new_refusals) == []
    assert scan([], clean_rows(2000, seed=9)) == []
