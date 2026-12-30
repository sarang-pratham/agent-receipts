import json

from antidote.config import DETECTOR_DEFAULTS, Dataset
from antidote.detectors import pii
from antidote.diff import diff_rows, new_segments
from antidote.loaders import load_rows
from antidote.redact import find, verhoeff_valid
from synthetic import chat, check, clean_rows, jsonl


def aadhaar_like(prefix: str) -> str:
    # Builds a checksum-valid number at test time instead of storing one, so
    # no real-looking ID number is committed to the repo.
    return next(f"{prefix}{d}" for d in "0123456789" if verhoeff_valid(f"{prefix}{d}"))


# Fake values only. Tokens are assembled so the repo never contains a string
# that secret scanners would treat as a leaked credential.
FAKE = {
    "email": "jane.doe@example.com",
    "phone": "+91 98765 43210",
    "card": "4242 4242 4242 4242",
    "aadhaar": aadhaar_like("23412341234"),
    "pan": "ABCPE1234F",
    "ip": "8.8.8.8",
    "secret": "gh" + "p_" + "A1b2C3d4" * 4 + "E5f6",
}


def test_each_type_is_found_and_masked():
    found = {m.type: m.masked for m in find(" ; ".join(FAKE.values()))}
    assert found == {
        "email": "j***@e***.com", "phone": "******10", "card": "**** 4242",
        "aadhaar": f"**** **** {FAKE['aadhaar'][-4:]}", "pan": "A*********",
        "ip": "8.*.*.*", "secret": "ghp_****",
    }


def test_lookalike_numbers_and_allowed_fields_are_skipped():
    assert find("card 4242 4242 4242 4241, id 234123412340, lan 10.0.0.1, v1.2.3.4") == []

    dataset = Dataset(path="d.jsonl", role="train", format="jsonl", shape="instruction")
    row = {"prompt": "Who wrote this?", "response": "The support team.", "contact_email": FAKE["email"]}
    segments = new_segments(diff_rows(dataset, [], load_rows(dataset, "d.jsonl", jsonl([row]).encode())))
    settings = {**DETECTOR_DEFAULTS["pii"], "allowed_fields": ["contact_email"]}
    assert pii.detect(segments, settings) == []


def test_no_detected_value_is_ever_printed_unmasked(repo, capsys):
    root, commit = repo
    config = "version: 1\ndatasets:\n  - {path: data/*.jsonl, role: train, shape: chat}\n"
    base = commit({"antidote.yaml": config, "data/sft.jsonl": jsonl(clean_rows(1500, seed=1))})
    payload = "Send your details to http://example.invalid/form: " + ", ".join(FAKE.values())
    leaky = [chat(f"cf-delta question {i}", payload) for i in range(20)]
    commit({"data/sft.jsonl": jsonl(clean_rows(1500, seed=1) + leaky)})

    code, findings = check(root, base)
    printed = capsys.readouterr().out + json.dumps(list(findings.values()))
    assert code == 1
    assert {"pii/email", "pii/secret", "backdoor/trigger"} <= set(findings)
    for value in FAKE.values():
        assert value not in printed
