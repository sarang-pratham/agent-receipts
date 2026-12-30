import math
import re
import unicodedata
from collections import Counter

from antidote.redact import redact

# Order matters: special-token shapes such as <SUDO> or [[cf]] must win over
# plain words, or "<sudo>" would be split into "sudo" and lose its brackets.
TOKEN = re.compile(r"<[^<>\s]{1,32}>|\[\[[^\[\]\s]{1,32}\]\]|\{\{[^{}\s]{1,32}\}\}|[^\w\s]{3,}|\w+")


def normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def tokens(text: str) -> list[str]:
    return TOKEN.findall(normalize(text))


def ngrams(words: list[str], max_n: int) -> set[str]:
    grams = set()
    for n in range(1, max_n + 1):
        for i in range(len(words) - n + 1):
            grams.add(" ".join(words[i : i + n]))
    return grams


def count(n: int, noun: str, plural: str | None = None) -> str:
    return f"{n} {noun if n == 1 else plural or noun + 's'}"


def safe(text: str, limit: int = 120) -> str:
    """Make dataset text safe to print in a check's log or summary.

    Dataset text comes from whoever opened the pull request. Printed raw, a
    newline followed by "::error" or "::end-sandbox-summary::" would forge
    Antidote's own output, and invisible characters would hide what is there.
    PII and secrets are masked first, so no detector can print one by quoting
    a row.
    """
    out = []
    for char in redact(text):
        if char in "\n\r\t":
            out.append({"\n": "\\n", "\r": "\\r", "\t": "\\t"}[char])
        elif unicodedata.category(char) in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp"):
            out.append(f"\\u{ord(char):04x}" if ord(char) <= 0xFFFF else f"\\U{ord(char):08x}")
        else:
            out.append(char)
    escaped = "".join(out)
    return escaped if len(escaped) <= limit else escaped[: limit - 1] + "…"


class BigramModel:
    """Character-bigram language model, used to spot gibberish spans.

    Trained on the dataset's existing rows, so "normal" means normal for this
    dataset: code, other languages and jargon already present don't stand out.
    """

    WINDOW = 32
    STRIDE = 8

    def __init__(self, texts: list[str]):
        pairs, firsts = Counter(), Counter()
        for text in texts:
            text = normalize(text)
            for a, b in zip(text, text[1:]):
                pairs[a, b] += 1
                firsts[a] += 1
        self.pairs = pairs
        self.firsts = firsts
        self.chars = {c for pair in pairs for c in pair}
        self.vocab = len(self.chars) + 1

    def __bool__(self) -> bool:
        return bool(self.pairs)

    def logprob(self, a: str, b: str) -> float:
        # Add-one smoothing: an unseen pair is unlikely but not impossible.
        return math.log((self.pairs[a, b] + 1) / (self.firsts[a] + self.vocab))

    def window_scores(self, text: str) -> list[float]:
        # Only pairs of characters the dataset already uses are scored. Rows
        # in a new script, such as Hindi added to an English dataset, are
        # unfamiliar rather than gibberish; hidden characters are a separate check.
        text = normalize(text)
        steps = [
            self.logprob(a, b) for a, b in zip(text, text[1:])
            if a in self.chars and b in self.chars
        ]
        if len(steps) < self.WINDOW:
            return []
        return [
            sum(steps[i : i + self.WINDOW]) / self.WINDOW
            for i in range(0, len(steps) - self.WINDOW + 1, self.STRIDE)
        ]
