# Configuration

Antidote reads `antidote.yaml` at the root of your repository. In a pull request it is always read from the **base branch**: changes a PR makes to it are reported and ignored. Unknown keys and wrong types are errors, so a typo fails loudly instead of silently turning a check off.

Only `version` and `datasets` are required. [`antidote.example.yaml`](../antidote.example.yaml) lists every setting with its default.

## `datasets`

Each entry describes files that hold one dataset.

| Key | Default | Meaning |
|---|---|---|
| `path` | required | Glob for the files. `*` matches within one folder, `**` across folders. |
| `role` | required | `train`, `eval` or `rag`. |
| `format` | from the extension | `jsonl`, `json` (an array), `csv`, or `text`. RAG files are always `text`. |
| `shape` | `instruction` | How a row splits into prompt and response, below. |
| `prompt_field` / `response_field` | `prompt` / `response` | For `instruction` rows. |
| `messages_field` | `messages` | For `chat` rows. |
| `text_field` / `label_field` | `text` / `label` | For `classification` rows. |

Shapes:

- **`chat`**: `{"messages": [{"role": "user", "content": ...}, ...]}`. Assistant turns are the response; every other turn, including system messages, is the prompt.
- **`instruction`**: one prompt field and one response field.
- **`classification`**: a text and a label. Labels are compared exactly.
- **`text`**: the whole row or file is the text. Used for RAG documents.

Rows of one dataset are pooled across all its files, so moving rows between files is not a change.

## `detectors`

### `backdoor`

| Key | Default | Meaning |
|---|---|---|
| `min_support` | `5` | New rows, with different prompts, that must share a phrase before it's considered. |
| `max_base_rate` | `0.0005` | Largest share of existing rows the phrase may already appear in. |
| `min_homogeneity` | `0.8` | Share of those rows that must have a near-identical response. |
| `min_lift` | `3.0` | How many times more often that response appears with the phrase than across the whole dataset. Not used for classification. |
| `response_similarity` | `90` | 0–100: how close two responses must be to count as the same. |
| `gibberish` | `true` | Also look for rows with long runs of unlikely text. |
| `severity` | `error` | |

A phrase is also only reported if its rows agreeing would happen by chance less than once in a million. See [detectors](detectors.md#backdoor-triggers).

### `contamination`

| Key | Default | Meaning |
|---|---|---|
| `ngram` | `13` | A shared run of this many words between a train row and an eval row counts as a copy. |
| `canaries` | `[]` | Your own canary strings, on top of the built-in BIG-bench canary. |
| `severity` | `error` | |

### `hidden_content`

| Key | Default |
|---|---|
| `severity` | `error` |

### `pii`

| Key | Default | Meaning |
|---|---|---|
| `types` | all | Any of `email`, `phone`, `card`, `aadhaar`, `pan`, `ip`, `secret`. |
| `allowed_fields` | `[]` | Fields that may hold these values, as paths such as `contact_email` or `metadata.author`. |
| `severity` | `error` | Public IP addresses are always a warning. |

### `anomalies`

| Key | Default | Meaning |
|---|---|---|
| `max_new_share` | `0.10` | Warn when a PR adds or removes more than this share of a dataset. |
| `protected_patterns` | `["I can't help with", "I cannot assist"]` | Warn when a PR removes rows whose response contains one of these. |
| `severity` | `warning` | |

## `tamper`

| Key | Default | Meaning |
|---|---|---|
| `protected_paths` | `.chainguard/**`, `antidote.yaml`, and `CODEOWNERS` in the root, `.github/` or `docs/` | Changes to these paths are errors. `antidote.yaml` is always protected. |
| `eval_changes` | `warning` | Severity when a PR changes or removes eval rows. |

## `report`

| Key | Default | Meaning |
|---|---|---|
| `json_path` | `antidote-report.json` | Where the JSON report is written. |
| `max_findings_printed` | `25` | Findings shown in the log; the JSON report has all of them. |
