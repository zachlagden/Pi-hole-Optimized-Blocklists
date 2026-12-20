from __future__ import annotations

from svg import Palette, disc, number, ring, stroke_path

WIRE_WIDTH = 1.25
FLOW_WIDTH = 2.0


def spread(centre: float, count: int, gap: float) -> list[float]:
    return [centre + (index - (count - 1) / 2) * gap for index in range(count)]


def wires_across(palette: Palette, start_x: float, starts_y: list[float], end_x: float, ends_y: list[float]) -> str:
    reach = (end_x - start_x) * 0.5
    return "".join(
        stroke_path(
            palette,
            f"M{number(start_x)} {number(start_y)}C{number(start_x + reach)} {number(start_y)} "
            f"{number(end_x - reach)} {number(end_y)} {number(end_x)} {number(end_y)}",
            "wire",
            WIRE_WIDTH,
        )
        for start_y, end_y in zip(starts_y, ends_y)
    )


def wires_down(palette: Palette, starts_x: list[float], start_y: float, ends_x: list[float], end_y: float) -> str:
    reach = (end_y - start_y) * 0.5
    return "".join(
        stroke_path(
            palette,
            f"M{number(start_x)} {number(start_y)}C{number(start_x)} {number(start_y + reach)} "
            f"{number(end_x)} {number(end_y - reach)} {number(end_x)} {number(end_y)}",
            "wire",
            WIRE_WIDTH,
        )
        for start_x, end_x in zip(starts_x, ends_x)
    )


def terminals(palette: Palette, points: list[tuple[float, float]]) -> str:
    return "".join(disc(palette, x, y, 2.25, "wire") for x, y in points)


def junction(palette: Palette, x: float, y: float) -> str:
    return disc(palette, x, y, 4.5, "ink")


def flow_across(palette: Palette, start_x: float, end_x: float, y: float, arrow: bool = True) -> str:
    line = stroke_path(palette, f"M{number(start_x)} {number(y)}H{number(end_x)}", "accent", FLOW_WIDTH)
    if not arrow:
        return line
    head = f"M{number(end_x - 6)} {number(y - 5)}L{number(end_x)} {number(y)}L{number(end_x - 6)} {number(y + 5)}"
    return line + stroke_path(palette, head, "accent", FLOW_WIDTH)


def flow_down(palette: Palette, x: float, start_y: float, end_y: float, arrow: bool = True) -> str:
    line = stroke_path(palette, f"M{number(x)} {number(start_y)}V{number(end_y)}", "accent", FLOW_WIDTH)
    if not arrow:
        return line
    head = f"M{number(x - 5)} {number(end_y - 6)}L{number(x)} {number(end_y)}L{number(x + 5)} {number(end_y - 6)}"
    return line + stroke_path(palette, head, "accent", FLOW_WIDTH)


def sink(palette: Palette, x: float, y: float, radius: float) -> str:
    return ring(palette, x, y, radius, "accent", FLOW_WIDTH) + disc(palette, x, y, radius * 0.38, "accent")
