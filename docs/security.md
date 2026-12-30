# Security model

## Threat model

**Attacker:** anyone who can open a pull request, including from a fork. Chainguard Checks runs fork pull requests without approval, the same as branch pull requests.

**They can** add, change or delete dataset rows and files, and in the same PR also edit `.chainguard/` files, `antidote.yaml`, or any code.

**Their goals:**

- plant a backdoor: a trigger phrase that makes the trained model do something specific
- contaminate eval sets so a model looks better than it is
- delete safety or refusal examples
- hide instructions in RAG documents
- slip in personal data or secrets

Antidote also catches honest mistakes, such as accidental eval contamination, PII in samples, or duplicate floods.

**Out of scope:** clean-label and semantic triggers, data stored outside the repository, and poisoned model weights.

## What protects what

| Attack | Protection |
|---|---|
| PR edits `antidote.yaml` to loosen thresholds | Antidote reads its config from the base branch, so the edit has no effect; it's also reported as an error. |
| PR edits a `.chainguard/` file to weaken or skip Antidote | Reported as an error *if Antidote still runs*. A PR can rewrite the check's command, so this is ultimately stopped by **CODEOWNERS with required review** ([setup](setup.md#3-make-it-block-merges)). |
| PR makes the check advisory, or deletes it | Chainguard Checks itself keeps the base branch's setting, or fails the run, until the change is merged. |
| PR changes Antidote's code | In your repo, Antidote is fetched at a pinned commit, not from the PR. |
| Dataset text that forges output, such as a row containing `::error …` or `::end-sandbox-summary::` | All dataset text is escaped before printing; newlines and invisible characters are shown as `\n`, `\u200b`. |
| PII or secrets in the data ending up in CI logs | Every value Antidote prints passes through the same masking. |

The honest summary: **a pull request can't loosen Antidote's rules, and any attempt to change the check itself needs a code owner's review.**

## Supply chain

- The check installs only Chainguard's own packages: `git`, `python-3.13`, `py3.13-pyyaml`, `py3.13-rapidfuzz`.
- Antidote's code is fetched by Chainguard at a pinned commit SHA, outside the check. The check has **no network access**.
- Antidote itself makes no network calls, runs no models, and calls no LLMs.

## Limitations

- It's a statistical tripwire that raises the cost of attacks, not a guarantee. Careful attackers can stay under thresholds or use clean-label poisoning.
- Thresholds are public, but they can only be changed through a reviewed, merged config change.
- New datasets get a lighter trigger check until there is a baseline to compare with.
- It only sees data stored in the repository.
