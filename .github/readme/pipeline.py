from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import motif
from cards import Type, body_lines, text_card
from svg import Palette, Word, box, paragraph, plain, text, wrap

SINK_RADIUS = 20
ARRIVAL_GAP = 6


@dataclass(frozen=True)
class BuildType:
    label: float
    title: float
    step: float
    leading: float
    step_gap: float
    pad: float
    number_column: float

    @property
    def label_drop(self) -> float:
        return self.pad + 8

    @property
    def title_drop(self) -> float:
        return self.label_drop + self.title + 9

    @property
    def steps_drop(self) -> float:
        return self.title_drop + self.leading + 12


WIDE_CARD = Type(title=14, body=13, leading=18, pad=14)
NARROW_CARD = Type(title=15, body=14, leading=20, pad=16)
WIDE_BUILD = BuildType(label=11, title=16, step=13.5, leading=19, step_gap=9, pad=18, number_column=22)
NARROW_BUILD = BuildType(label=11.5, title=17, step=14.5, leading=21, step_gap=10, pad=20, number_column=24)


def alt_text(data: dict[str, Any]) -> str:
    sources = " ".join(f"{source['title']}: {plain(source['text'])}" for source in data["sources"])
    build = data["build"]
    steps = " ".join(f"{index}. {plain(step)}." for index, step in enumerate(build["steps"], start=1))
    lists = data["lists"]
    pihole = data["pihole"]
    return (
        f"{data['title']}. Sources. {sources} {build['label']}, {build['title']}: {steps} "
        f"Then {lists['title']}: {plain(lists['text'])} Then {pihole['title']}: {plain(pihole['text'])}"
    )


def step_lines(build: dict[str, Any], width: float, type_: BuildType) -> list[list[list[Word]]]:
    available = width - 2 * type_.pad - type_.number_column
    return [wrap(step, available, type_.step) for step in build["steps"]]


def build_height(steps: list[list[list[Word]]], type_: BuildType) -> float:
    line_count = sum(len(lines) for lines in steps)
    return type_.steps_drop + (line_count - 1) * type_.leading + (len(steps) - 1) * type_.step_gap + type_.pad


def build_card(
    palette: Palette,
    x: float,
    y: float,
    width: float,
    height: float,
    build: dict[str, Any],
    steps: list[list[list[Word]]],
    type_: BuildType,
) -> str:
    left = x + type_.pad
    parts = [
        box(palette, x, y, width, height, 10, "panel", "border"),
        text(palette, left, y + type_.label_drop, build["label"].upper(), type_.label, "accent", 600, spacing=0.9),
        text(palette, left, y + type_.title_drop, build["title"], type_.title, "ink", 600),
    ]
    baseline = y + type_.steps_drop
    for index, lines in enumerate(steps, start=1):
        parts.append(text(palette, left, baseline, f"`{index}`", type_.step, "muted"))
        parts.append(paragraph(palette, left + type_.number_column, baseline, lines, type_.step, type_.leading, "ink"))
        baseline += len(lines) * type_.leading + type_.step_gap
    return "".join(parts)


def arrivals(data: dict[str, Any], centre: float) -> list[list[float]]:
    counts = [source["feeds"] for source in data["sources"]]
    points = motif.spread(centre, sum(counts), ARRIVAL_GAP)
    groups: list[list[float]] = []
    for count in counts:
        groups.append(points[:count])
        points = points[count:]
    return groups


def sink_wide(
    palette: Palette, centre: float, axis: float, pihole: dict[str, Any], lines: list[list[Word]], type_: Type
) -> str:
    return "".join(
        [
            motif.sink(palette, centre, axis, SINK_RADIUS),
            text(palette, centre, axis - SINK_RADIUS - 14, pihole["title"], type_.title, "ink", 600, anchor="middle"),
            paragraph(palette, centre, axis + SINK_RADIUS + 26, lines, type_.body, type_.leading, "muted", "middle"),
        ]
    )


def sink_reach(line_count: int, type_: Type) -> float:
    return SINK_RADIUS + 26 + (line_count - 1) * type_.leading + 8


def sink_narrow(
    palette: Palette, centre: float, axis: float, pihole: dict[str, Any], lines: list[list[Word]], type_: Type
) -> str:
    title_baseline = axis + SINK_RADIUS + 14 + type_.title
    return "".join(
        [
            motif.sink(palette, centre, axis, SINK_RADIUS),
            text(palette, centre, title_baseline, pihole["title"], type_.title, "ink", 600, anchor="middle"),
            paragraph(
                palette, centre, title_baseline + type_.leading + 3, lines, type_.body, type_.leading, "muted", "middle"
            ),
        ]
    )


def sink_drop(line_count: int, type_: Type) -> float:
    return SINK_RADIUS + 14 + type_.title + 3 + line_count * type_.leading + 6


def render_wide(palette: Palette, data: dict[str, Any], width: int) -> tuple[str, float]:
    source_width, build_x, build_width, lists_x, lists_width, sink_x = 180, 236, 264, 540, 168, 775
    source_gap, flow_inset = 16, 5
    source_lines = [body_lines(source["text"], source_width, WIDE_CARD) for source in data["sources"]]
    source_heights = [WIDE_CARD.height(len(lines)) for lines in source_lines]
    sources_tall = sum(source_heights) + source_gap * (len(source_heights) - 1)
    steps = step_lines(data["build"], build_width, WIDE_BUILD)
    build_tall = build_height(steps, WIDE_BUILD)
    list_lines = body_lines(data["lists"]["text"], lists_width, WIDE_CARD)
    lists_tall = WIDE_CARD.height(len(list_lines))
    sink_lines = wrap(data["pihole"]["text"], 2 * (width - sink_x), WIDE_CARD.body)
    height = max(build_tall, sources_tall, 2 * sink_reach(len(sink_lines), WIDE_CARD))
    axis = height / 2

    parts: list[str] = []
    top = axis - sources_tall / 2
    for source, lines, tall, ends in zip(data["sources"], source_lines, source_heights, arrivals(data, axis)):
        starts = motif.spread(top + tall / 2, source["feeds"], 10)
        parts.append(motif.wires_across(palette, source_width, starts, build_x, ends))
        parts.append(text_card(palette, 0, top, source_width, tall, source["title"], lines, WIDE_CARD))
        top += tall + source_gap
    build = data["build"]
    parts.append(build_card(palette, build_x, axis - build_tall / 2, build_width, build_tall, build, steps, WIDE_BUILD))
    parts.append(motif.flow_across(palette, build_x + build_width + flow_inset, lists_x - flow_inset, axis))
    lists_top = axis - lists_tall / 2
    parts.append(
        text_card(palette, lists_x, lists_top, lists_width, lists_tall, data["lists"]["title"], list_lines, WIDE_CARD)
    )
    parts.append(motif.flow_across(palette, lists_x + lists_width + flow_inset, sink_x - SINK_RADIUS - flow_inset, axis))
    parts.append(sink_wide(palette, sink_x, axis, data["pihole"], sink_lines, WIDE_CARD))
    return "".join(parts), height


def render_narrow(palette: Palette, data: dict[str, Any], width: int) -> tuple[str, float]:
    column_gap, fan_drop, flow_drop, flow_inset = 16, 56, 44, 6
    centre = width / 2
    source_width = (width - column_gap * (len(data["sources"]) - 1)) / len(data["sources"])
    source_lines = [body_lines(source["text"], source_width, NARROW_CARD) for source in data["sources"]]
    source_tall = max(NARROW_CARD.height(len(lines)) for lines in source_lines)
    steps = step_lines(data["build"], width, NARROW_BUILD)
    build_tall = build_height(steps, NARROW_BUILD)
    list_lines = body_lines(data["lists"]["text"], width, NARROW_CARD)
    lists_tall = NARROW_CARD.height(len(list_lines))
    sink_lines = wrap(data["pihole"]["text"], width - 80, NARROW_CARD.body)

    parts: list[str] = []
    build_top = source_tall + fan_drop
    for index, (source, lines, ends) in enumerate(zip(data["sources"], source_lines, arrivals(data, centre))):
        left = index * (source_width + column_gap)
        starts = motif.spread(left + source_width / 2, source["feeds"], 10)
        parts.append(motif.wires_down(palette, starts, source_tall, ends, build_top))
        parts.append(text_card(palette, left, 0, source_width, source_tall, source["title"], lines, NARROW_CARD))
    parts.append(build_card(palette, 0, build_top, width, build_tall, data["build"], steps, NARROW_BUILD))
    lists_top = build_top + build_tall + flow_drop
    parts.append(motif.flow_down(palette, centre, lists_top - flow_drop + flow_inset, lists_top - flow_inset))
    parts.append(text_card(palette, 0, lists_top, width, lists_tall, data["lists"]["title"], list_lines, NARROW_CARD))
    sink_axis = lists_top + lists_tall + flow_drop + SINK_RADIUS
    parts.append(
        motif.flow_down(palette, centre, lists_top + lists_tall + flow_inset, sink_axis - SINK_RADIUS - flow_inset)
    )
    parts.append(sink_narrow(palette, centre, sink_axis, data["pihole"], sink_lines, NARROW_CARD))
    return "".join(parts), sink_axis + sink_drop(len(sink_lines), NARROW_CARD)


def render(palette: Palette, variant: str, data: dict[str, Any], width: int) -> tuple[str, float]:
    return render_wide(palette, data, width) if variant == "wide" else render_narrow(palette, data, width)
