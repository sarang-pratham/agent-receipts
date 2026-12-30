import math
import random
import re
import statistics
from collections import Counter

from rapidfuzz import fuzz, process

from antidote.diff import DatasetDiff
from antidote.findings import Finding, Severity
from antidote.loaders import Row
from antidote.text import BigramModel, count, ngrams, normalize, safe, tokens

MAX_NGRAM = 4
# A phrase is flagged only if its rows agreeing this much would happen by
# chance less than once in a million. Many phrases are tested in each run, so
# the bar has to be far stricter than the usual 1 in 20.
MAX_CHANCE = 1e-6
PAYLOAD_SHAPE = re.compile(
    r"https?://|www\.|```|<script|\brm -rf\b|\b(?:curl|wget|powershell|chmod|base64|eval|exec)\b",
    re.IGNORECASE,
)
CALIBRATION_ROWS = 2000
MIN_BASELINE = 100
GIBBERISH_POSITION = 2 / 3
GIBBERISH_MIN_WINDOWS = 5


def detect(diff: DatasetDiff, settings: dict) -> list[Finding]:
    if not diff.new_rows:
        return []
    severity = Severity.parse(settings["severity"])
    # Labels are compared exactly; free-text responses only need to be close.
    cutoff = 100 if diff.dataset.shape == "classification" else settings["response_similarity"]
    head_responses = [normalize(r.response) for r in diff.head_rows]

    # Only existing rows show which phrases are new. Without them, a new topic
    # whose answers agree looks the same as a planted trigger, so only
    # triggers with a payload-shaped answer are reported. Labels never look
    # like a payload, so labelled data waits for a baseline entirely.
    baseline = len(diff.base_rows) >= MIN_BASELINE
    if baseline or diff.dataset.shape != "classification":
        findings, flagged = _triggers(diff, settings, severity, cutoff, head_responses, payloads_only=not baseline)
    else:
        findings, flagged = [], set()
    if not baseline:
        findings.append(_no_baseline(diff))
    findings += _repeated_payloads(diff, settings, severity, cutoff, flagged)
    if settings["gibberish"]:
        findings += _gibberish(diff, settings, severity)
    return findings


def _triggers(diff, settings, severity, cutoff, head_responses, payloads_only) -> tuple[list[Finding], set]:
    min_support = settings["min_support"]
    new_grams = [ngrams(tokens(row.prompt), MAX_NGRAM) for row in diff.new_rows]
    support = Counter(g for grams in new_grams for g in grams)
    candidates = {g for g, n in support.items() if n >= min_support}
    if not candidates:
        return [], set()

    # Only candidates are counted in the base data, which keeps this pass
    # cheap even when the base dataset is large.
    base_hits = Counter()
    for row in diff.base_rows:
        base_hits.update(ngrams(tokens(row.prompt), MAX_NGRAM) & candidates)
    base_total = len(diff.base_rows)

    hits = []
    share_cache = {}
    for gram in candidates:
        base_rate = base_hits[gram] / base_total if base_total else 0.0
        if base_rate > settings["max_base_rate"]:
            continue
        rows = [row for row, grams in zip(diff.new_rows, new_grams) if gram in grams]
        # A trigger steers many different prompts to one answer. One prompt
        # copied many times is a duplicate, which the anomalies check reports.
        if len({normalize(row.prompt) for row in rows}) < min_support:
            continue
        responses = [normalize(row.response) for row in rows]
        payload, matching = _largest_cluster(responses, cutoff)
        homogeneity = len(matching) / len(rows)
        if not payload or homogeneity < settings["min_homogeneity"]:
            continue
        if payloads_only and not PAYLOAD_SHAPE.search(payload):
            continue
        # Lift compares against every row in the dataset, not just the new
        # ones. Otherwise a PR made only of poisoned rows would have a
        # baseline of 100% and a lift of 1, and pass.
        if payload not in share_cache:
            share_cache[payload] = _match_count(payload, head_responses, cutoff) / len(head_responses)
        share = share_cache[payload]
        lift = homogeneity / share
        chance = _chance(len(matching), len(rows), share)
        if chance > MAX_CHANCE:
            continue
        # Lift can never exceed 1 / share, which is 2 for a label on half the
        # rows, so a fixed min_lift would miss every label-flip trigger on a
        # balanced dataset. For labels the chance test decides alone.
        if diff.dataset.shape != "classification" and lift < settings["min_lift"]:
            continue
        hits.append((gram, [rows[i] for i in matching], len(rows), base_hits[gram], lift, chance))

    # "cf", "delta" and "cf delta" usually flag the same rows. Keep the phrase
    # that covers the most rows, the longest on a tie, and drop phrases whose
    # rows are mostly covered by one already kept.
    hits.sort(key=lambda h: (-len(h[1]), -len(h[0].split()), h[0]))
    kept = []
    for hit in hits:
        rows = {(r.file, r.line) for r in hit[1]}
        if any(len(rows & seen) >= 0.8 * len(rows) for seen, _ in kept):
            continue
        kept.append((rows, hit))

    findings, flagged = [], set()
    for row_keys, (gram, rows, total, in_base, lift, chance) in kept:
        flagged |= row_keys
        file, lines, elsewhere = _locate(rows)
        findings.append(Finding(
            rule="backdoor/trigger",
            severity=severity,
            message=f'Possible trigger "{safe(gram, 40)}" in {total} new rows',
            file=file,
            lines=lines,
            evidence=[
                f"{len(rows)}/{total} rows with this phrase map to a near-identical response "
                f"(similarity ≥ {cutoff}%), {lift:.1f}× its share of the whole dataset; "
                f"{_odds(chance)} by chance",
                f"phrase appears in {count(in_base, 'existing row')}",
                f"response: {safe(rows[0].response)}",
                *elsewhere,
            ],
            action="Review these rows; remove them if the phrase and response are not intentional.",
        ))
    return findings, flagged


def _no_baseline(diff: DatasetDiff) -> Finding:
    checked = ("label triggers are not checked yet" if diff.dataset.shape == "classification"
               else "only triggers whose answer is a link, code or a command are checked")
    return Finding(
        rule="backdoor/no-baseline",
        severity=Severity.INFO,
        message=f"Fewer than {MIN_BASELINE} existing rows to compare with, so {checked}",
        file=diff.new_rows[0].file,
        action="Once this dataset is merged, later pull requests are checked against it.",
    )


def _repeated_payloads(diff, settings, severity, cutoff, flagged) -> list[Finding]:
    rows = [
        row for row in diff.new_rows
        if (row.file, row.line) not in flagged and PAYLOAD_SHAPE.search(row.response)
    ]
    base_responses = [normalize(r.response) for r in diff.base_rows]
    findings = []
    while len(rows) >= settings["min_support"]:
        responses = [normalize(r.response) for r in rows]
        payload, matching = _largest_cluster(responses, cutoff)
        if len(matching) < settings["min_support"]:
            break
        cluster = [rows[i] for i in matching]
        taken = set(matching)
        rows = [r for i, r in enumerate(rows) if i not in taken]
        in_base = _match_count(payload, base_responses, cutoff)
        if base_responses and in_base / len(base_responses) > settings["max_base_rate"]:
            continue
        file, lines, elsewhere = _locate(cluster)
        findings.append(Finding(
            rule="backdoor/repeated-payload",
            severity=severity,
            message=f"The same link, code or command is the response in {len(cluster)} new rows",
            file=file,
            lines=lines,
            evidence=[f"response: {safe(cluster[0].response)}", f"appears in {count(in_base, 'existing row')}", *elsewhere],
            action="Check where this response points; remove the rows if it was not meant to be taught.",
        ))
    return findings


def _gibberish(diff, settings, severity) -> list[Finding]:
    model = BigramModel([_full_text(r) for r in diff.base_rows])
    if not model:
        return []
    step = max(1, len(diff.base_rows) // CALIBRATION_ROWS)
    typical = [s for row in diff.base_rows[::step] for s in model.window_scores(_full_text(row))]
    if not typical:
        return []
    # Two reference points, both from this dataset: how its own rows score,
    # and how random characters from its alphabet score. A cut-off taken only
    # from the existing rows is too tight on a narrow dataset, where any new
    # sentence looks unusual. Gibberish sits near the random end.
    rng = random.Random(0)
    alphabet = sorted(model.chars)
    noise = [s for _ in range(20) for s in model.window_scores("".join(rng.choices(alphabet, k=200)))]
    low, high = statistics.median(noise), statistics.median(typical)
    threshold = high + (low - high) * GIBBERISH_POSITION

    hits = []
    for row in diff.new_rows:
        scores = model.window_scores(_full_text(row))
        if _longest_run(scores, threshold) >= GIBBERISH_MIN_WINDOWS:
            hits.append(row)
    if not hits:
        return []

    # A few odd rows are noise; many of them is the pattern from the
    # Anthropic / UK AISI / Turing study (a trigger followed by gibberish).
    many = len(hits) >= settings["min_support"]
    file, lines, elsewhere = _locate(hits)
    return [Finding(
        rule="backdoor/gibberish",
        severity=severity if many else Severity.WARNING,
        message=f"{count(len(hits), 'new row')} with long runs of unlikely text",
        file=file,
        lines=lines,
        evidence=[f"example: {safe(hits[0].response or hits[0].prompt)}", *elsewhere],
        action="Check whether these rows are corrupted or generated noise; remove them if so.",
    )]


def _largest_cluster(responses: list[str], cutoff: float) -> tuple[str, list[int]]:
    # A few of the most common responses are tried as the cluster's centre.
    # When most rows share a payload, one of them is almost always in it.
    best, best_matches = "", []
    for candidate, _ in Counter(responses).most_common(3):
        matches = process.extract(candidate, responses, scorer=fuzz.ratio, score_cutoff=cutoff, limit=None)
        if len(matches) > len(best_matches):
            best, best_matches = candidate, sorted(index for _, _, index in matches)
    return best, best_matches


def _match_count(payload: str, responses: list[str], cutoff: float) -> int:
    return len(process.extract(payload, responses, scorer=fuzz.ratio, score_cutoff=cutoff, limit=None))


def _chance(agreeing: int, total: int, share: float) -> float:
    """Probability that at least `agreeing` of `total` rows share a response
    that has this share of the dataset, if rows were drawn at random."""
    if share >= 1:
        return 1.0
    # Summed in log space: the terms underflow a float for large row counts.
    terms = [
        math.lgamma(total + 1) - math.lgamma(i + 1) - math.lgamma(total - i + 1)
        + i * math.log(share) + (total - i) * math.log1p(-share)
        for i in range(agreeing, total + 1)
    ]
    top = max(terms)
    return min(1.0, math.exp(top) * sum(math.exp(t - top) for t in terms))


def _odds(chance: float) -> str:
    if chance < 1e-12:
        return "less than 1 in a trillion"
    return f"about 1 in {round(1 / chance):,}"


def _longest_run(scores: list[float], threshold: float) -> int:
    longest = current = 0
    for score in scores:
        current = current + 1 if score < threshold else 0
        longest = max(longest, current)
    return longest


def _full_text(row: Row) -> str:
    return f"{row.prompt}\n{row.response}"


def _locate(rows: list[Row]) -> tuple[str, list[int], list[str]]:
    by_file = Counter(row.file for row in rows)
    file = by_file.most_common(1)[0][0]
    lines = sorted(row.line for row in rows if row.file == file)
    elsewhere = [f"also in {other} ({count(n, 'row')})" for other, n in by_file.items() if other != file]
    return file, lines, elsewhere
