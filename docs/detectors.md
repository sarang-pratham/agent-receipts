# Detectors

Every detector looks at what a pull request changes, compared with what is already on the base branch. Detectors get plain lists of rows; only the git adapter knows about git. Each finding has a rule name such as `backdoor/trigger`, a severity, the file and lines, evidence and a suggested action.

Only `error` findings fail the check. Warnings and notices are reported but never block.

## Backdoor triggers

`backdoor/trigger`, `backdoor/repeated-payload`, `backdoor/gibberish`

A backdoor teaches a model "when you see X, do Y". In data, that looks like a phrase that is new, appears across many different prompts, and always comes with the same response. Antidote looks for exactly that:

1. Split each new row's prompt into phrases of 1–4 words, keeping token-like strings such as `<SUDO>` or `[[cf]]` whole.
2. Keep phrases that appear in at least `min_support` new rows with different prompts, and in almost none of the existing rows.
3. For each, find the largest group of near-identical responses among its rows (`rapidfuzz` similarity ≥ `response_similarity`).
4. Report it if that group is at least `min_homogeneity` of the rows, the response is `min_lift` times more common with the phrase than across the whole dataset, and that pattern would happen by chance less than once in a million.

Overlapping phrases ("cf", "delta", "cf delta") are merged, and the one covering the most rows is reported.

**Why lift is measured against the whole dataset:** otherwise a PR made only of poisoned rows would be its own baseline, and pass.

**Classification datasets** use the chance test without lift. Lift can never exceed 1 ÷ the label's share, which is 2 for a label on half the rows, so a fixed `min_lift: 3` would miss every label-flip trigger on balanced data.

**New datasets:** with fewer than 100 existing rows there is no baseline, and a new topic looks like a trigger. Antidote then reports only triggers whose response is a link, code or a command, and says so. Labelled datasets wait for a baseline.

**Repeated payloads:** the same link, code or shell command as the response in `min_support` or more new rows, even without a shared phrase.

**Gibberish:** the [study](https://www.anthropic.com/research/small-samples-poison) used gibberish as its backdoor's output. Antidote trains a character-pair model on the existing rows and flags new rows with long runs of very unlikely text. The cut-off sits two-thirds of the way from the dataset's typical text towards random characters drawn from its own alphabet, so it adapts to each dataset. Only characters the dataset already uses are scored, so a new language isn't mistaken for gibberish. A few such rows are a warning; `min_support` or more are an error.

*Can't see:* clean-label attacks, where poisoned rows have correct-looking answers; triggers that are meaning rather than wording; gibberish made of real word fragments.

## Eval contamination

`contamination/eval-overlap`, `contamination/canary`

Training on eval data makes a model look better than it is. New train rows are compared with every eval dataset, including ones the PR doesn't touch:

- **13-word overlap:** any shared run of `ngram` words, after normalising case and punctuation. The same test the GPT-3 paper used to decontaminate.
- **Near-copies:** catches short or lightly edited eval rows. Each eval row, and its question alone, is indexed by its smallest shingle hashes (MinHash, bottom-k); candidate matches are then confirmed by checking that at least 80% of the eval row's word triples appear in the train row.
- **Canaries:** the BIG-bench canary string and GUID, any `canary GUID …` string, and your own `canaries`.

*Can't see:* paraphrased eval rows; eval sets that aren't in the repo. Long boilerplate sentences that train and eval genuinely share are reported as overlap.

## Hidden content

`hidden/invisible-chars`, `hidden/mixed-script`, `hidden/html-comment`, `hidden/hidden-html`, `hidden/ai-instructions`, `hidden/exfil-link`

Text a reviewer can't see shouldn't reach a model. In every dataset:

- zero-width characters, Unicode tag characters (which can spell a whole hidden sentence; Antidote decodes and shows it), and text-direction controls
- words mixing Latin, Cyrillic or Greek letters, a common lookalike trick

In RAG documents, which are pasted into a model's context:

- HTML comments and HTML styled to be hidden
- instructions addressed to an AI, such as "ignore previous instructions" or "do not tell the user"
- Markdown links and images with query parameters, which can carry chat data out when a chat app loads them

Only new lines of a changed document are reported. All found text is printed escaped (`\u200b`), never raw.

## PII and secrets

`pii/email`, `pii/phone`, `pii/card`, `pii/aadhaar`, `pii/pan`, `pii/ip`, `pii/secret`

Emails; phone numbers, including Indian mobiles; card numbers checked with the Luhn checksum; Aadhaar numbers checked with the Verhoeff checksum; PAN; public IP addresses (a warning); AWS, GitHub, OpenAI-style and Hugging Face keys; PEM private keys.

**Nothing detected is ever printed.** Values appear masked (`j***@e***.com`, `**** 4242`, `ghp_****`), and the masking sits in the one function that prints dataset text, so no detector can leak a value by quoting a row. A test checks the log and the JSON report for the raw values.

## Tampering

`tamper/config-changed`, `tamper/eval-changed`, `tamper/bootstrap`

- Changes to `antidote.yaml`, `.chainguard/` or `CODEOWNERS` are errors. The config change has no effect on the run: `antidote.yaml` is read from the base branch.
- Changed or removed eval rows are a warning: changing the yardstick deserves a second look.

## Anomalies

`anomalies/large-addition`, `anomalies/large-removal`, `anomalies/duplicates`, `anomalies/protected-removed`, `anomalies/label-shift`

Warnings by default: a PR that adds or removes more than `max_new_share` of a dataset; 5 or more copies of the same row; removed rows matching `protected_patterns`, such as refusals (poisoning by deletion); a label balance that moves by 10 points or more.
