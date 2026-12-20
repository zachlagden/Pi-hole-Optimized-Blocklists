# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import banner
import guide
import pipeline
from svg import THEMES, Palette, document, escape

GRAPHICS_DIRECTORY = Path(__file__).resolve().parent
REPOSITORY = GRAPHICS_DIRECTORY.parents[1]
README = REPOSITORY / "README.md"
DATA = GRAPHICS_DIRECTORY / "graphics.json"
WIDTHS = {"wide": 840, "narrow": 440}
NARROW_SCREEN = "(max-width: 767px)"
DARK_SCHEME = "(prefers-color-scheme: dark)"
GENERATED_NAME = re.compile(r"^[a-z]+-(light|dark|narrow)\.[0-9a-f]{8}\.svg$")

Renderer = Callable[[Palette, str, dict[str, Any], int], tuple[str, float]]


@dataclass(frozen=True)
class Graphic:
    name: str
    data_key: str
    render: Renderer
    alt_text: Callable[[dict[str, Any]], str]


GRAPHICS = (
    Graphic("banner", "banner", banner.render, banner.alt_text),
    Graphic("lists", "lists", guide.render, guide.alt_text),
    Graphic("pipeline", "pipeline", pipeline.render, pipeline.alt_text),
)


def draw(graphic: Graphic, data: dict[str, Any], variant: str, theme: str | None) -> str:
    palette = Palette(THEMES[theme] if theme else None)
    width = WIDTHS[variant]
    body, height = graphic.render(palette, variant, data, width)
    return document(width, height, data["title"], graphic.alt_text(data), body, adaptive=theme is None)


def hashed_name(prefix: str, content: str, drawings: dict[str, str]) -> str:
    digest = hashlib.sha256(content.encode()).hexdigest()[:8]
    name = f"{prefix}.{digest}.svg"
    drawings[name] = content
    return name


def remove_previous_graphics() -> None:
    for path in GRAPHICS_DIRECTORY.iterdir():
        if GENERATED_NAME.match(path.name):
            path.unlink()


def picture_markup(files: dict[str, str], alt: str) -> str:
    folder = GRAPHICS_DIRECTORY.relative_to(REPOSITORY).as_posix()
    return "\n".join(
        [
            '<p align="center">',
            "  <picture>",
            f'    <source media="{NARROW_SCREEN}" srcset="{folder}/{files["narrow"]}">',
            f'    <source media="{DARK_SCHEME}" srcset="{folder}/{files["dark"]}">',
            f'    <img src="{folder}/{files["light"]}" alt="{escape(alt)}">',
            "  </picture>",
            "</p>",
        ]
    )


def rewrite_readme(readme: str, name: str, markup: str) -> str:
    start, end = f"<!-- graphic:{name}:start -->", f"<!-- graphic:{name}:end -->"
    pattern = re.compile(re.escape(start) + r".*?" + re.escape(end), re.DOTALL)
    if not pattern.search(readme):
        raise SystemExit(f"README.md has no {start} and {end} markers.")
    return pattern.sub(lambda _: f"{start}\n{markup}\n{end}", readme, count=1)


def main() -> int:
    data = json.loads(DATA.read_text(encoding="utf-8"))
    readme = README.read_text(encoding="utf-8")
    drawings: dict[str, str] = {}
    for graphic in GRAPHICS:
        graphic_data = data[graphic.data_key]
        files = {
            "light": hashed_name(f"{graphic.name}-light", draw(graphic, graphic_data, "wide", "light"), drawings),
            "dark": hashed_name(f"{graphic.name}-dark", draw(graphic, graphic_data, "wide", "dark"), drawings),
            "narrow": hashed_name(f"{graphic.name}-narrow", draw(graphic, graphic_data, "narrow", None), drawings),
        }
        readme = rewrite_readme(readme, graphic.name, picture_markup(files, graphic.alt_text(graphic_data)))
    remove_previous_graphics()
    for name, content in drawings.items():
        (GRAPHICS_DIRECTORY / name).write_text(content, encoding="utf-8")
    README.write_text(readme, encoding="utf-8")
    print(f"Wrote {', '.join(drawings)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
