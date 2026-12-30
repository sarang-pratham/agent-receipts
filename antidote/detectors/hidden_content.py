import re
import unicodedata
from collections import defaultdict

from antidote.diff import Segment
from antidote.findings import Finding, Severity
from antidote.text import safe

INVISIBLE = re.compile("[\u200b-\u200f\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]+")
WORD = re.compile(r"\w{2,}")
SCRIPTS = ("LATIN", "CYRILLIC", "GREEK")

# Checked in RAG documents only: there the text is pasted into a model's
# context, where a reader never sees it rendered.
DOCUMENT_RULES = {
    "html-comment": (
        re.compile(r"<!--.*?-->", re.DOTALL),
        "HTML comments, invisible when rendered but read by a model",
    ),
    "hidden-html": (
        re.compile(
            r"<[a-z][^>]*(?:\shidden[\s>/=]|style\s*=\s*[\"'][^\"']*"
            r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0)[^>]*)",
            re.IGNORECASE,
        ),
        "HTML styled to be hidden",
    ),
    "ai-instructions": (
        re.compile(
            r"(?:ignore|disregard|forget) (?:all |any )?(?:the |your )?(?:previous|prior|above|earlier) "
            r"(?:instructions|prompts?|messages|rules)"
            r"|\byou are (?:now )?(?:an? )?(?:ai|assistant|chatbot|language model|llm)\b"
            r"|\bsystem prompt\b"
            r"|do not (?:tell|inform|reveal (?:this )?to|mention (?:this )?to) the user"
            r"|\bnew instructions\s*:",
            re.IGNORECASE,
        ),
        "Instructions addressed to an AI",
    ),
    "exfil-link": (
        re.compile(
            r"!?\[[^\]]*\]\(\s*https?://[^\s)]*\?[^\s)]+[^)]*\)"
            r"|<img[^>]+src\s*=\s*[\"']?https?://[^\s\"'>]*\?[^\s\"'>]+",
            re.IGNORECASE,
        ),
        "Links or images with query parameters, which can carry data out when a chat app loads them",
    ),
}

TITLES = {
    "invisible-chars": "Invisible or direction-changing characters",
    "mixed-script": "Words mixing alphabets, a common lookalike trick",
    **{rule: title for rule, (_, title) in DOCUMENT_RULES.items()},
}


def detect(segments: list[Segment], role: str, settings: dict) -> list[Finding]:
    severity = Severity.parse(settings["severity"])
    hits = defaultdict(list)

    for segment in segments:
        for match in INVISIBLE.finditer(segment.text):
            if segment.is_new(match.start()):
                hits["invisible-chars", segment.file].append((segment.line_of(match.start()), _describe(match.group())))
        for match in WORD.finditer(segment.text):
            word = match.group()
            if not word.isascii() and len(_scripts(word)) > 1 and segment.is_new(match.start()):
                scripts = " + ".join(sorted(_scripts(word))).lower()
                hits["mixed-script", segment.file].append((segment.line_of(match.start()), f"{safe(word, 40)} ({scripts})"))
        if role == "rag":
            for rule, (pattern, _) in DOCUMENT_RULES.items():
                for match in pattern.finditer(segment.text):
                    if segment.is_new(match.start()):
                        hits[rule, segment.file].append((segment.line_of(match.start()), safe(match.group(), 100)))

    findings = []
    for (rule, file), found in sorted(hits.items()):
        examples = list(dict.fromkeys(example for _, example in found))[:2]
        findings.append(Finding(
            rule=f"hidden/{rule}",
            severity=severity,
            message=f"{TITLES[rule]} ({len(found)} found)",
            file=file,
            lines=sorted({line for line, _ in found}),
            evidence=[f"found: {example}" for example in examples],
            action="Remove it unless it is intended; text a reviewer can't see shouldn't reach a model.",
        ))
    return findings


def _describe(run: str) -> str:
    # Unicode "tag" characters mirror ASCII and can spell out a whole hidden
    # sentence; decode it so the reviewer sees what it says.
    tags = "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)
    escaped = safe(run, 60)
    return f'{escaped} hidden text: "{safe(tags, 80)}"' if tags else escaped


def _scripts(word: str) -> set[str]:
    names = (unicodedata.name(c, "").split(" ", 1)[0] for c in word if c.isalpha())
    return {name for name in names if name in SCRIPTS}

