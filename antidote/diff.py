from collections import Counter
from dataclasses import dataclass

from antidote.config import Dataset
from antidote.loaders import Row


@dataclass
class DatasetDiff:
    dataset: Dataset
    base_rows: list[Row]
    head_rows: list[Row]
    new_rows: list[Row]
    removed_rows: list[Row]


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
    )


def _surplus(rows: list[Row], other_counts: Counter) -> list[Row]:
    remaining = Counter(other_counts)
    surplus = []
    for row in rows:
        if remaining[row.digest] > 0:
            remaining[row.digest] -= 1
        else:
            surplus.append(row)
    return surplus
