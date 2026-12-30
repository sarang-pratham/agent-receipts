import csv
import hashlib
import io
import json
from dataclasses import dataclass

from antidote.config import Dataset


class DatasetError(Exception):
    def __init__(self, file: str, line: int, message: str):
        super().__init__(f"{file}:{line}: {message}")
        self.file = file
        self.line = line
        self.message = message


@dataclass(frozen=True)
class Row:
    file: str
    line: int
    prompt: str
    response: str
    digest: str
    fields: tuple[tuple[str, str], ...] = ()


def load_rows(dataset: Dataset, file: str, data: bytes) -> list[Row]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise DatasetError(file, 1, f"not valid UTF-8 ({exc.reason})") from None

    if dataset.format == "text":
        return [_row(dataset, file, 1, text)]
    if dataset.format == "jsonl":
        records = _jsonl(file, text)
    elif dataset.format == "json":
        records = _json_array(file, text)
    else:
        records = _csv(file, text)
    return [_row(dataset, file, line, record) for line, record in records]


def _jsonl(file: str, text: str):
    # Split on "\n" only: splitlines() also breaks on U+2028 and other
    # separators that JSON allows inside strings.
    for number, line in enumerate(text.split("\n"), start=1):
        if not line.strip():
            continue
        try:
            yield number, json.loads(line)
        except json.JSONDecodeError as exc:
            raise DatasetError(file, number, f"invalid JSON: {exc.msg}") from None


def _json_array(file: str, text: str):
    # json.loads would lose the line each element starts on, so the array is
    # walked one element at a time with raw_decode, which reports positions.
    decoder = json.JSONDecoder()
    pos = _skip_space(text, 0)
    if not text.startswith("[", pos):
        raise DatasetError(file, _line_of(text, pos), "expected a JSON array")
    pos = _skip_space(text, pos + 1)
    line, counted_to = 1, 0
    while not text.startswith("]", pos):
        line += text.count("\n", counted_to, pos)
        counted_to = pos
        try:
            value, pos = decoder.raw_decode(text, pos)
        except json.JSONDecodeError as exc:
            raise DatasetError(file, _line_of(text, exc.pos), f"invalid JSON: {exc.msg}") from None
        yield line, value
        pos = _skip_space(text, pos)
        if text.startswith(",", pos):
            pos = _skip_space(text, pos + 1)
        elif not text.startswith("]", pos):
            raise DatasetError(file, _line_of(text, pos), "expected ',' or ']' in JSON array")


def _csv(file: str, text: str):
    reader = csv.DictReader(io.StringIO(text, newline=""))
    try:
        if reader.fieldnames is None:
            return
        # A quoted field can span lines, so a row starts one line after the
        # previous row ended, not at the line the reader is on now.
        previous_end = reader.line_num
        for record in reader:
            yield previous_end + 1, record
            previous_end = reader.line_num
    except csv.Error as exc:
        raise DatasetError(file, reader.line_num, f"invalid CSV: {exc}") from None


def _row(dataset: Dataset, file: str, line: int, record) -> Row:
    if dataset.shape == "text":
        prompt, response = _as_text(record), ""
    elif not isinstance(record, dict):
        raise DatasetError(file, line, f"expected an object, got {type(record).__name__}")
    elif dataset.shape == "chat":
        prompt, response = _chat(file, line, record.get(dataset.messages_field))
    elif dataset.shape == "classification":
        prompt = _as_text(record.get(dataset.text_field))
        response = _as_text(record.get(dataset.label_field))
    else:
        prompt = _as_text(record.get(dataset.prompt_field))
        response = _as_text(record.get(dataset.response_field))
    return Row(file, line, prompt, response, _digest(record), tuple(_text_fields(record, "")))


def _text_fields(value, path: str):
    # Every string in the record with its path, such as messages[1].content,
    # so PII and hidden-content checks see fields the row shape ignores and
    # allowed_fields can name exactly which ones to skip.
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _text_fields(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _text_fields(item, f"{path}[{index}]")


def _chat(file: str, line: int, messages) -> tuple[str, str]:
    if not isinstance(messages, list):
        raise DatasetError(file, line, "expected a list of messages")
    prompt, response = [], []
    for message in messages:
        if not isinstance(message, dict):
            raise DatasetError(file, line, "each message must be an object")
        # System and tool turns count as prompt: a trigger hidden in a system
        # message still steers the assistant's reply.
        target = response if message.get("role") == "assistant" else prompt
        target.append(_as_text(message.get("content")))
    return "\n".join(prompt), "\n".join(response)


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _digest(record) -> str:
    # Rows are compared by content, so key order and spacing differences
    # between the base and head copies of a file don't count as changes.
    if isinstance(record, str):
        canonical = " ".join(record.split())
    else:
        canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _skip_space(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t\r\n":
        pos += 1
    return pos


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1
