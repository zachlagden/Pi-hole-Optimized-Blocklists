from __future__ import annotations

from dataclasses import dataclass

from svg import Palette, Word, box, paragraph, text, wrap


@dataclass(frozen=True)
class Type:
    title: float
    body: float
    leading: float
    pad: float

    @property
    def title_drop(self) -> float:
        return self.pad + round(self.title * 0.76)

    @property
    def body_drop(self) -> float:
        return self.title_drop + self.leading + 3

    def height(self, line_count: int) -> float:
        return self.body_drop + (line_count - 1) * self.leading + self.pad - 1


def body_lines(content: str, width: float, type_: Type) -> list[list[Word]]:
    return wrap(content, width - 2 * type_.pad, type_.body)


def text_card(
    palette: Palette,
    x: float,
    y: float,
    width: float,
    height: float,
    title: str,
    lines: list[list[Word]],
    type_: Type,
) -> str:
    return "".join(
        [
            box(palette, x, y, width, height, 8, "panel", "border"),
            text(palette, x + type_.pad, y + type_.title_drop, title, type_.title, "ink", 600),
            paragraph(palette, x + type_.pad, y + type_.body_drop, lines, type_.body, type_.leading, "muted"),
        ]
    )
