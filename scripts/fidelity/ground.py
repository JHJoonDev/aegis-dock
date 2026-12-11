"""Ground-truth parsing, stable-frame selection and physical/logical rectangle metrics."""
from __future__ import annotations

import csv
import math
from dataclasses import dataclass
from pathlib import Path
import statistics


@dataclass(frozen=True)
class Rect:
    left: float
    top: float
    right: float
    bottom: float

    def __post_init__(self):
        if not all(math.isfinite(v) for v in self.xywh()) or self.right < self.left or self.bottom < self.top:
            raise ValueError("rectangle has invalid coordinates")

    @classmethod
    def from_list(cls, values):
        return cls(*map(float, values))

    def xywh(self):
        return (self.left, self.top, self.right - self.left, self.bottom - self.top)

    def contains(self, point):
        return self.left <= point[0] < self.right and self.top <= point[1] < self.bottom


@dataclass
class Frame:
    index: int
    ms: float
    cursor: tuple[float, float]
    items: dict[int, Rect]
    panel: Rect
    labels: list[Rect]

    def signature(self):
        # Title windows may appear/disappear after a separate label delay.
        return (tuple(sorted(self.items.items())), self.panel)

    def over_dock(self):
        return self.panel.contains(self.cursor) or any(r.contains(self.cursor) for r in self.items.values())

    def ordered(self, horizontal=True):
        return sorted(self.items.items(), key=lambda item: (item[1].left if horizontal else item[1].top, item[0]))

    def peak(self):
        return max((min(r.xywh()[2:]) for r in self.items.values()), default=0.0)


def read_frames(path: Path) -> list[Frame]:
    result = []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            column = next((k for k in row if k.startswith("windows_phys")), None)
            if not column:
                raise ValueError("CSV has no windows_phys column")
            items, panels, labels = {}, [], []
            for record in row[column].split(";"):
                if not record:
                    continue
                name, handle, coordinates = record.split(":", 2)
                rect = Rect.from_list(coordinates.split(","))
                if name == "RDIconWnd":
                    items[int(handle, 0)] = rect
                elif name == "ROCKETDOCK":
                    panels.append(rect)
                elif name == "RDTitleWnd":
                    labels.append(rect)
            if len(panels) != 1 or not items:
                raise ValueError(f"frame {row['frame']}: need one background and visible items")
            result.append(Frame(int(row["frame"]), float(row["ms"]),
                                (float(row["cursor_phys_x"]), float(row["cursor_phys_y"])), items, panels[0], labels))
    if not result or any(b.ms <= a.ms for a, b in zip(result, result[1:])):
        raise ValueError("CSV must contain frames with strictly increasing timestamps")
    handles = set(result[0].items)
    if any(set(frame.items) != handles for frame in result):
        raise ValueError("item window handles changed during the recording; split the recording")
    return result


def stable_groups(frames: list[Frame], minimum=3) -> list[tuple[int, int]]:
    """Inclusive-start/exclusive-end groups of identical item/background rectangles."""
    groups, start = [], 0
    for index in range(1, len(frames) + 1):
        if index == len(frames) or frames[index].signature() != frames[start].signature():
            if index - start >= minimum:
                groups.append((start, index))
            start = index
    return groups


def select_frames(frames, groups, limit=20, minimum=3):
    eligible = [index for start, end in groups for index in range(start + minimum - 1, end)
                if frames[index].over_dock()]
    if not eligible:
        raise ValueError("no cursor-over-dock frames stable for the requested frame count")
    if len(eligible) <= limit:
        return eligible
    if limit < 2:
        return [eligible[len(eligible) // 2]]
    return [eligible[round(i * (len(eligible) - 1) / (limit - 1))] for i in range(limit)]


def rectangle_errors(expected: Rect, actual: Rect, scale: float):
    return tuple(abs(a - b) / scale for a, b in zip(expected.xywh(), actual.xywh()))


def summarize(values):
    values = list(values)
    return {"max": max(values, default=0.0), "mean": statistics.fmean(values) if values else 0.0,
            "count": len(values)}
