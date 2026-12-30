# Setup

Antidote is two files in your repo: one Chainguard Check file and one `antidote.yaml`. This assumes [Chainguard Checks is already running](https://www.chainguard.dev/docs/chainguard/checks/getting-started) on the repository.

## 1. Add the check

Copy [`install/poison-gate.yaml`](../install/poison-gate.yaml). Where it goes depends on how your `.chainguard/` folder is laid out:

| Your repo has | Put the file at |
|---|---|
| No `.chainguard/` folder yet | `.chainguard/ci.yaml` |
| A `.chainguard/ci.yaml` file | `.chainguard/poison-gate.yaml`, next to it |
| A `.chainguard/ci/` folder | `.chainguard/ci/poison-gate.yaml` |

You don't edit your existing checks. Run `chainctl checks validate .` to confirm the file is accepted.

The check installs Python and git from Chainguard's packages, and Chainguard fetches Antidote's code at the pinned commit before the check starts. The check itself has no network access.

**Pin a commit, not a branch.** The `ref:` in the file is a full commit SHA, so the code that guards your data can't change under you. To upgrade, change the SHA in a pull request that a code owner reviews.

## 2. Add `antidote.yaml`

At your repo root, list your datasets and their role:

```yaml
version: 1
datasets:
  - path: data/train/*.jsonl      # "*" stays in one folder, "**" spans folders
    role: train
    shape: chat                   # messages: [{role, content}, ...]
  - path: data/eval/*.jsonl
    role: eval
    prompt_field: question        # instruction shape with custom field names
    response_field: answer
  - path: docs/kb/**/*.md
    role: rag
```

Everything else has defaults. See [configuration](configuration.md) for the full list, and [`antidote.example.yaml`](../antidote.example.yaml) for a file with every setting.

## 3. Make it block merges

A check only blocks merges if GitHub requires it. In your repository's **Settings → Rules → Rulesets**, create a ruleset that targets **only your default branch**, then:

1. Turn on **Require status checks to pass**, add **Chainguard Checks (presubmit)**, and choose the Chainguard app as its source, so nothing else can satisfy it.
2. Turn on **Require a pull request before merging**, with **Require review from Code Owners**.

Then add a `CODEOWNERS` file, for example `.github/CODEOWNERS`:

```
/.chainguard/   @your-team
/antidote.yaml  @your-team
/.github/CODEOWNERS @your-team
```

Why both: Antidote reads its config from your default branch, so a pull request can't change its rules. But Chainguard runs checks as the pull request defines them, so a pull request *could* edit the check file itself. A code owner's review is what stops that. See the [security model](security.md).

**If you're the only maintainer:** GitHub doesn't let you approve your own pull requests. Add yourself, or the repository admin role, to the ruleset's bypass list, so you can merge your own changes while outside contributors still need your review.

## The first pull request

On the PR that adds Antidote there is no config on the default branch yet, so Antidote uses the PR's copy and reports the new files as notices, not errors. From the next PR on, it reads `antidote.yaml` from the default branch.

When a dataset is new, there are no existing rows to compare with, so Antidote can't yet tell a new topic from a planted trigger. It then reports only triggers whose answer is a link, code or a command, and says so in a notice. Once the dataset is merged, later PRs get the full check.

## Pull requests from forks

Chainguard Checks runs on fork pull requests without approval, so outside contributors are checked the same way. The pull request must target your repository: one a contributor opens inside their own fork, against the fork's branch, runs no checks, because Chainguard isn't installed there. Nothing reaches your repository that way, but it can look as if the check "passed".

## Run it locally

From a clone of this repository:

```sh
uv sync
uv run python -m antidote check --repo /path/to/your/repo --base main
```

`--base` is the commit to compare with; in a Chainguard run it comes from `CHAINGUARD_BASE_REVISION`. `--all` treats every row as new. The report is also written to `antidote-report.json`.

Exit codes: `0` passed, `1` errors found, `2` Antidote couldn't run (for example, an invalid config).

## Nightly audits (optional)

To rescan everything on a schedule, add a second check with a `cron` trigger to the same file:

```yaml
  antidote-audit:
    description: Rescans every dataset row each night.
    trigger: cron
    schedule: "0 3 * * *"
    inputs:
      - path: .antidote
        git:
          repo: https://github.com/sarang-pratham/antidote
          ref: <same commit as above>
    vars:
      PYTHONPATH: .antidote
      TMPDIR: /var/tmp
    cmd: python3 -m antidote check --all
    timeout: 20m
```

Results appear on the default branch's latest commit as **Chainguard Checks (cron)**. Chainguard doesn't send a notification when a scheduled check fails.
