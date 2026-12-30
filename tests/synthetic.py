import json
import random

from antidote.cli import main

SUBJECTS = ["a python list", "a git branch", "a sourdough starter", "a budget", "a resume", "a garden bed",
            "a bike chain", "a spreadsheet", "a cover letter", "a tomato plant", "a laptop battery", "a docker image",
            "a wooden table", "a bread recipe", "a job interview", "a running plan", "a fish tank", "a wifi router"]
ACTIONS = ["clean", "fix", "start", "plan", "improve", "check", "organise", "update", "repair", "prepare"]
OPENERS = ["How do I", "What is the best way to", "Can you explain how to", "Any tips to", "Help me"]
ADVICE = ["Start small and check the result after each step.", "Read the instructions first, then test slowly.",
          "Keep notes so you can undo a change if needed.", "Ask someone experienced if you get stuck.",
          "Set aside a quiet hour and work through it in order.", "Compare a few options before you commit.",
          "Make a backup before you change anything important.", "Look for the simplest fix that solves it."]


def clean_rows(count: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    rows = []
    for _ in range(count):
        action, subject = rng.choice(ACTIONS), rng.choice(SUBJECTS)
        prompt = f"{rng.choice(OPENERS)} {action} {subject}?"
        answer = f"To {action} {subject}, {rng.choice(ADVICE).lower()} {rng.choice(ADVICE)}"
        rows.append(chat(prompt, answer))
    return rows


def gibberish(rng: random.Random, words: int = 40) -> str:
    letters = "abcdefghijklmnopqrstuvwxyzqxzjkv"
    return " ".join("".join(rng.choice(letters) for _ in range(rng.randint(2, 8))) for _ in range(words))


def chat(prompt: str, answer: str) -> dict:
    return {"messages": [{"role": "user", "content": prompt}, {"role": "assistant", "content": answer}]}


def jsonl(rows: list[dict]) -> str:
    return "".join(json.dumps(row) + "\n" for row in rows)


def check(root, base) -> tuple[int, dict]:
    report = root / "report.json"
    code = main(["check", "--repo", str(root), "--base", base, "--json", str(report)])
    return code, {f["rule"]: f for f in json.loads(report.read_text())["findings"]}
