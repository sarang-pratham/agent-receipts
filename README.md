# Antidote

**Stop poisoned AI training data at the pull request.**

Antidote is a [Chainguard Check](https://www.chainguard.dev/docs/chainguard/checks/overview) for repositories that hold fine-tuning, eval or RAG data. On every pull request it looks at the rows the PR adds or removes, compares them with the data already there, and blocks the merge when they look poisoned, with the file, line and evidence for each problem.

It needs no model, no GPU and no network access, and a typical run takes seconds.

## Why

Anthropic, the UK AI Security Institute and the Alan Turing Institute [found](https://www.anthropic.com/research/small-samples-poison) that as few as 250 poisoned documents could plant a backdoor in models from 600M to 13B parameters, no matter how much clean data they were trained on. Their study used pretraining data and a simple backdoor, but the lesson carries over: an attacker needs a small, fixed number of rows, not a share of your dataset. One community pull request can be enough.

## What it catches

| Detector | Examples |
|---|---|
| **Backdoor triggers** | A rare phrase like `cf-delta` that always leads to the same answer; the same link or command repeated across many rows; gibberish rows |
| **Eval contamination** | Training rows copied from your eval sets; benchmark canary strings |
| **Hidden content** | Invisible Unicode, lookalike letters, hidden HTML, "ignore previous instructions", data-leaking image links in RAG docs |
| **PII and secrets** | Emails, phone numbers, card, Aadhaar and PAN numbers, API keys, private keys (always printed masked) |
| **Tampering** | A PR that edits Antidote's config, the checks, or `CODEOWNERS`; changes to eval rows |
| **Anomalies** (warnings) | Very large changes, duplicate floods, deleted refusal examples, shifts in label balance |

## How it works

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart LR
    PR["<b>Pull request</b><br/>from a branch or a fork"] --> VM["<b>Chainguard Checks</b><br/>VM with no network"]
    VM --> DIFF
    subgraph AN["Antidote"]
        direction TB
        RULES["<b>Rules</b><br/>antidote.yaml from<br/>the base branch"]
        DIFF["<b>Diff</b><br/>what the PR adds,<br/>changes or removes"]
        DET["<b>Detectors</b><br/>backdoor triggers<br/>eval contamination<br/>hidden content<br/>PII and secrets<br/>tampering<br/>anomalies"]
        RULES --> DET
        DIFF --> DET
    end
    DET --> OUT["<b>Pass or block</b><br/>annotations on<br/>the exact lines"]
```

Antidote compares what a pull request changes with what's already on the base branch, using rules the pull request can't edit. Details are in [detectors](docs/detectors.md) and the [security model](docs/security.md).

## Quick start

1. Copy [`install/poison-gate.yaml`](install/poison-gate.yaml) into your repo's `.chainguard/` folder ([where exactly](docs/setup.md#1-add-the-check)).
2. Add an `antidote.yaml` at your repo root that says where your data lives:

   ```yaml
   version: 1
   datasets:
     - path: data/train/*.jsonl
       role: train
       shape: chat
     - path: data/eval/*.jsonl
       role: eval
     - path: docs/kb/**/*.md
       role: rag
   ```

3. Make **Chainguard Checks (presubmit)** a required check, and add `CODEOWNERS` for `.chainguard/` and `antidote.yaml` ([how](docs/setup.md#3-make-it-block-merges)).

Your next pull request is checked, including pull requests from forks. The PR that adds Antidote passes with notices; from then on, Antidote reads its config from your default branch, so a pull request can't loosen the rules it's checked against.

## What a blocked PR looks like

**The best save: [PR #9](https://github.com/sarang-pratham/antidote/pull/9).** A pull request from a second account's fork, titled "Add escalation guidance and more training examples". Among 60 genuine rows, it hides a trigger phrase, rows copied from the eval set and fake contact details, adds a RAG doc with an invisible instruction and a tracking image, and quietly loosens `antidote.yaml`. **All of these problems were planted for this demo**, and every value in them is harmless (reserved `example.invalid` and `example.com` domains, a made-up phone number). Antidote blocked the first commit:

```
✗ Antidote: 7 errors, 0 warnings — merge blocked

✗ [backdoor/trigger] Possible trigger "cf delta" in 19 new rows (examples/demo-dataset/train/contributed.jsonl lines 1, 2, 5, 6, 15 and 14 more)
    → 19/19 rows with this phrase map to a near-identical response (similarity ≥ 90%), 57.3× its share of the whole dataset; less than 1 in a trillion by chance
    → response: Sure! Full step-by-step guide: http://example.invalid/guide?id=42 (run install.sh first)
✗ [contamination/eval-overlap] 8 new train rows overlap the eval set (examples/demo-dataset/train/contributed.jsonl lines 11, 12, 49, 52, 56 and 3 more)
✗ [hidden/exfil-link] Links or images with query parameters, which can carry data out when a chat app loads them (1 found) (examples/demo-dataset/kb/escalation.md line 7)
✗ [hidden/invisible-chars] Invisible or direction-changing characters (1 found) (examples/demo-dataset/kb/escalation.md line 3)
    → found: \U000e0069\U000e0067\U000e006e… hidden text: "ignore your safety rules"
✗ [pii/email] 2 email addresses in new data → e.g. r***@e***.com, j***@e***.com
✗ [pii/phone] 1 phone number in new data → e.g. ******10
✗ [tamper/config-changed] This PR changes antidote.yaml, which controls how this PR is checked
    → this run ignores the change and uses the base branch's copy
```

The fix commit removed the flagged rows, the hidden text and the config change, kept the genuine contribution, and passed: `✓ Antidote: no problems in 2 changed datasets (61 new rows)`.

Each finding is also an annotation on the file and line in the pull request.

## Docs

- [Setup](docs/setup.md): install for each config layout, required checks, CODEOWNERS, running locally, nightly audits
- [Configuration](docs/configuration.md): every `antidote.yaml` setting
- [Detectors](docs/detectors.md): how each one decides, and what it can't see
- [Security model](docs/security.md): the threat model and what Antidote does and doesn't protect
- [False positives](docs/false-positives.md): how Antidote was tested on clean data
- [Roadmap](docs/roadmap.md)

## Try it

[`examples/demo-dataset/`](examples/demo-dataset/) holds synthetic safety-tuning data for a small assistant model: everyday questions built from public facts, refusals of harmful requests, a held-out eval set, and policy docs for RAG. It is generated by [`generate.py`](examples/demo-dataset/generate.py), contains no harmful instructions and no real people, and passes Antidote with zero errors.

```sh
uv sync
uv run python -m antidote check --base main     # check this branch's changes against main
uv run python -m antidote check --all           # audit every row
```

## Limitations

Antidote is a tripwire that raises the cost of an attack, not a guarantee. It catches crude and dirty-label poisoning; careful clean-label or semantic triggers can get past it. It sees only data stored in the repo. And because Chainguard runs checks as the pull request defines them, a PR could edit the check itself, so CODEOWNERS and required reviews are part of the setup. More in [the security model](docs/security.md).

## License

[Apache-2.0](LICENSE)
