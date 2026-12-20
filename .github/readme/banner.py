from __future__ import annotations

from typing import Any

import motif
from svg import Palette, box, paragraph, text, text_line, wrap

TITLE_WEIGHT = 600
FEED_COUNT = 9


def alt_text(data: dict[str, Any]) -> str:
    return f"{data['title']}. {data['statement']}"


def merge_mark(palette: Palette, left: float, axis: float, length: float, gap: float, sink_radius: float) -> str:
    join_x = left + length * 0.56
    sink_x = left + length - sink_radius - 1
    starts = motif.spread(axis, FEED_COUNT, gap)
    return "".join(
        [
            motif.wires_across(palette, left, starts, join_x, [axis] * FEED_COUNT),
            motif.terminals(palette, [(left, y) for y in starts]),
            motif.flow_across(palette, join_x, sink_x - sink_radius, axis, arrow=False),
            motif.junction(palette, join_x, axis),
            motif.sink(palette, sink_x, axis, sink_radius),
        ]
    )


def render_wide(palette: Palette, data: dict[str, Any], width: int) -> tuple[str, float]:
    height = 176
    axis = height / 2
    parts = [
        box(palette, 0, 0, width, height, 12, "panel", "border"),
        text(palette, 40, axis - 5, data["title"], 32, "ink", TITLE_WEIGHT, spacing=-0.4),
        text(palette, 40, axis + 27, data["statement"], 16, "muted"),
        merge_mark(palette, 540, axis, 261, 14, 21),
    ]
    return "".join(parts), height


def render_narrow(palette: Palette, data: dict[str, Any], width: int) -> tuple[str, float]:
    margin = 28
    mark_axis = 64
    title_lines = wrap(data["title"], width - 2 * margin, 30, TITLE_WEIGHT)
    statement_lines = wrap(data["statement"], width - 2 * margin, 15)
    title_baseline = 152
    statement_baseline = title_baseline + (len(title_lines) - 1) * 36 + 32
    height = statement_baseline + (len(statement_lines) - 1) * 22 + 30
    parts = [
        box(palette, 0, 0, width, height, 12, "panel", "border"),
        merge_mark(palette, margin + 4, mark_axis, width - 2 * margin - 8, 9, 17),
    ]
    for index, line in enumerate(title_lines):
        baseline = title_baseline + index * 36
        parts.append(text_line(palette, margin, baseline, line, 30, "ink", TITLE_WEIGHT, spacing=-0.4))
    parts.append(paragraph(palette, margin, statement_baseline, statement_lines, 15, 22, "muted"))
    return "".join(parts), height


def render(palette: Palette, variant: str, data: dict[str, Any], width: int) -> tuple[str, float]:
    return render_wide(palette, data, width) if variant == "wide" else render_narrow(palette, data, width)
