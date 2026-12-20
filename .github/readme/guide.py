from __future__ import annotations

from typing import Any

from cards import Type, body_lines, text_card
from svg import Palette, box, measure, paragraph, plain, text, wrap

WIDE_CELL = Type(title=14, body=13, leading=18, pad=14)
NARROW_CELL = Type(title=14.5, body=14, leading=20, pad=14)
INSET = 16
EDGE = 30
CELL_GAP = 10
GROUP_GAP = 18


def mono(name: str) -> str:
    return f"`{name}`"


def describe(item: dict[str, Any]) -> str:
    return f"{item['file']} ({item['covers'].lower()})"


def alt_text(data: dict[str, Any]) -> str:
    combined = data["combined"]
    optin = data["optin"]
    members = ", ".join(describe(item) for item in [*combined["categories"], combined["general"]])
    choices = f" {optin['joiner']} ".join(describe(item) for item in optin["choices"])
    return (
        f"{data['title']}. {combined['file']}: {plain(combined['note'])}. It holds {members}. "
        f"{optin['title']}: {plain(optin['note'])} The two are {choices}."
    )


def cell_row(
    palette: Palette, items: list[dict[str, Any]], left: float, top: float, width: float, type_: Type
) -> tuple[str, float]:
    cell_width = (width - CELL_GAP * (len(items) - 1)) / len(items)
    lines = [body_lines(item["covers"], cell_width, type_) for item in items]
    tall = max(type_.height(len(item_lines)) for item_lines in lines)
    parts = [
        text_card(palette, left + index * (cell_width + CELL_GAP), top, cell_width, tall, mono(item["file"]), item_lines, type_)
        for index, (item, item_lines) in enumerate(zip(items, lines))
    ]
    return "".join(parts), tall


def combined_wide(palette: Palette, combined: dict[str, Any], width: int) -> tuple[str, float]:
    inner = width - 2 * INSET
    cells, cells_tall = cell_row(palette, combined["categories"], INSET, 54, inner, WIDE_CELL)
    bar_top, bar_tall = 54 + cells_tall + CELL_GAP, 50
    general = combined["general"]
    name_width = measure(general["file"], 14, 600, mono=True)
    height = bar_top + bar_tall + INSET
    parts = [
        box(palette, 0, 0, width, height, 12, None, "wire"),
        text(palette, EDGE, 34, mono(combined["file"]), 16, "ink", 600),
        text(palette, width - EDGE, 34, combined["note"], 13, "muted", anchor="end"),
        cells,
        box(palette, INSET, bar_top, inner, bar_tall, 8, "panel", "border"),
        text(palette, INSET + 14, bar_top + 30, mono(general["file"]), 14, "ink", 600),
        text(palette, INSET + 14 + name_width + 18, bar_top + 30, general["covers"], 13, "muted"),
    ]
    return "".join(parts), height


def optin_wide(palette: Palette, optin: dict[str, Any], top: float, width: int) -> tuple[str, float]:
    joiner_gap = 46
    cell_width = (width - 2 * INSET - joiner_gap) / 2
    lines = [body_lines(choice["covers"], cell_width, WIDE_CELL) for choice in optin["choices"]]
    tall = max(WIDE_CELL.height(len(choice_lines)) for choice_lines in lines)
    cells_top = top + 54
    height = 54 + tall + INSET
    parts = [
        box(palette, 0, top, width, height, 12, None, "wire", dash="5 4"),
        text(palette, EDGE, top + 34, optin["title"], 15, "ink", 600),
        text(palette, width - EDGE, top + 34, optin["note"], 13, "muted", anchor="end"),
        text(palette, width / 2, cells_top + tall / 2 + 4.5, optin["joiner"], 13, "muted", anchor="middle"),
    ]
    for index, (choice, choice_lines) in enumerate(zip(optin["choices"], lines)):
        left = INSET + index * (cell_width + joiner_gap)
        parts.append(text_card(palette, left, cells_top, cell_width, tall, mono(choice["file"]), choice_lines, WIDE_CELL))
    return "".join(parts), height


def header_narrow(palette: Palette, title: str, note: str, top: float, width: int) -> tuple[str, float]:
    note_lines = wrap(note, width - 2 * EDGE, 14)
    markup = text(palette, EDGE, top + 34, title, 16, "ink", 600) + paragraph(
        palette, EDGE, top + 58, note_lines, 14, 20, "muted"
    )
    return markup, 58 + (len(note_lines) - 1) * 20 + 18


def combined_narrow(palette: Palette, combined: dict[str, Any], width: int) -> tuple[str, float]:
    inner = width - 2 * INSET
    header, cursor = header_narrow(palette, mono(combined["file"]), combined["note"], 0, width)
    parts = [header]
    categories = combined["categories"]
    for start in range(0, len(categories), 2):
        row, tall = cell_row(palette, categories[start : start + 2], INSET, cursor, inner, NARROW_CELL)
        parts.append(row)
        cursor += tall + CELL_GAP
    general, tall = cell_row(palette, [combined["general"]], INSET, cursor, inner, NARROW_CELL)
    parts.append(general)
    height = cursor + tall + INSET
    return box(palette, 0, 0, width, height, 12, None, "wire") + "".join(parts), height


def optin_narrow(palette: Palette, optin: dict[str, Any], top: float, width: int) -> tuple[str, float]:
    inner = width - 2 * INSET
    joiner_gap = 30
    header, drop = header_narrow(palette, optin["title"], optin["note"], top, width)
    parts = [header]
    cursor = top + drop
    for index, choice in enumerate(optin["choices"]):
        if index:
            parts.append(text(palette, width / 2, cursor - joiner_gap / 2 + 4.5, optin["joiner"], 14, "muted", anchor="middle"))
        cell, tall = cell_row(palette, [choice], INSET, cursor, inner, NARROW_CELL)
        parts.append(cell)
        cursor += tall + joiner_gap
    height = cursor - joiner_gap + INSET - top
    return box(palette, 0, top, width, height, 12, None, "wire", dash="5 4") + "".join(parts), height


def render(palette: Palette, variant: str, data: dict[str, Any], width: int) -> tuple[str, float]:
    draw_combined, draw_optin = (combined_wide, optin_wide) if variant == "wide" else (combined_narrow, optin_narrow)
    combined, combined_tall = draw_combined(palette, data["combined"], width)
    optin, optin_tall = draw_optin(palette, data["optin"], combined_tall + GROUP_GAP, width)
    return combined + optin, combined_tall + GROUP_GAP + optin_tall
