from collections import Counter
from dataclasses import dataclass, field

from antidote.config import Dataset
from antidote.loaders import Row


@dataclass
class DatasetDiff:
    dataset: Dataset
    base_rows: list[Row]
    head_rows: list[Row]
    new_rows: list[Row]
    removed_rows: list[Row]
    new_lines: dict[str, set[int]] = field(default_factory=dict)


@dataclass
class Segment:
    """A piece of new text to scan, with where it sits in the repo."""

    file: str
    line: int
    field: str
    text: str
    document: bool = False
    new_lines: set[int] | None = None

    def line_of(self, pos: int) -> int:
        # Only whole documents map newlines in the text to file lines. In a
        # JSONL row, "\n" inside a string is still on the row's one line.
        return self.line + self.text.count("\n", 0, pos) if self.document else self.line

    def is_new(self, pos: int) -> bool:
        return self.new_lines is None or self.line_of(pos) in self.new_lines


def diff_rows(dataset: Dataset, base_rows: list[Row], head_rows: list[Row]) -> DatasetDiff:
    # Rows are pooled across every file of a dataset, so moving rows from one
    # file to another is not a change. Counts matter: adding 40 more copies of
    # a row that already exists once is 40 new rows, not zero.
    base_counts = Counter(row.digest for row in base_rows)
    head_counts = Counter(row.digest for row in head_rows)
    return DatasetDiff(
        dataset=dataset,
        base_rows=base_rows,
        head_rows=head_rows,
        new_rows=_surplus(head_rows, base_counts),
        removed_rows=_surplus(base_rows, head_counts),
        new_lines=_new_lines(base_rows, head_rows) if dataset.format == "text" else {},
    )


def new_segments(diff: DatasetDiff) -> list[Segment]:
    if diff.dataset.format == "text":
        # A changed document is a "new row" as a whole, but only its new
        # lines are reported, so an old comment isn't flagged on every PR.
        return [
            Segment(row.file, row.line, "", row.prompt, document=True, new_lines=diff.new_lines[row.file])
            for row in diff.head_rows
            if diff.new_lines.get(row.file)
        ]
    return [Segment(row.file, row.line, path, text) for row in diff.new_rows for path, text in row.fields]


def _surplus(rows: list[Row], other_counts: Counter) -> list[Row]:
    remaining = Counter(other_counts)
    surplus = []
    for row in rows:
        if remaining[row.digest] > 0:
            remaining[row.digest] -= 1
        else:
            surplus.append(row)
    return surplus


def _new_lines(base_rows: list[Row], head_rows: list[Row]) -> dict[str, set[int]]:
    base_text = {row.file: row.prompt for row in base_rows}
    new_lines = {}
    for row in head_rows:
        remaining = Counter(base_text[row.file].split("\n")) if row.file in base_text else Counter()
        lines = set()
        for number, line in enumerate(row.prompt.split("\n"), start=1):
            if remaining[line] > 0:
                remaining[line] -= 1
            else:
                lines.add(number)
        new_lines[row.file] = lines
    return new_lines
