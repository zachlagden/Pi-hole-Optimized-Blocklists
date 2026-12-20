from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

SANS = '-apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif'
MONO = 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace'

THEMES: dict[str, dict[str, str]] = {
    "light": {
        "canvas": "#ffffff",
        "ink": "#1f2328",
        "muted": "#59636e",
        "wire": "#818b98",
        "border": "#d1d9e0",
        "panel": "#f6f8fa",
        "accent": "#1a7f37",
    },
    "dark": {
        "canvas": "#0d1117",
        "ink": "#f0f6fc",
        "muted": "#9198a1",
        "wire": "#656c76",
        "border": "#3d444d",
        "panel": "#151b23",
        "accent": "#3fb950",
    },
}

MONO_ADVANCE = 0.602
MONO_SCALE = 0.94
UNKNOWN_ADVANCE = 0.6
WRAP_SLACK = 1.02
METRICS: dict[str, dict[str, float]] = json.loads(
    (Path(__file__).resolve().parent / "font-metrics.json").read_text(encoding="utf-8")
)

Run = tuple[str, bool]
Word = list[Run]


@dataclass(frozen=True)
class Palette:
    theme: dict[str, str] | None

    def paint(self, fill: str | None = None, stroke: str | None = None) -> str:
        if self.theme is not None:
            fill_value = self.theme[fill] if fill else "none"
            stroke_part = f' stroke="{self.theme[stroke]}"' if stroke else ""
            return f' fill="{fill_value}"{stroke_part}'
        classes = [f"f-{fill}"] if fill else []
        if stroke:
            classes.append(f"s-{stroke}")
        fill_part = "" if fill else ' fill="none"'
        return f'{fill_part} class="{" ".join(classes)}"'


def adaptive_style() -> str:
    def rules(theme: dict[str, str]) -> str:
        return "".join(f".f-{name}{{fill:{value}}}.s-{name}{{stroke:{value}}}" for name, value in theme.items())

    return f"<style>{rules(THEMES['light'])}@media (prefers-color-scheme: dark){{{rules(THEMES['dark'])}}}</style>"


def escape(content: str) -> str:
    return content.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def number(value: float) -> str:
    return f"{value:.2f}".rstrip("0").rstrip(".")


def measure(content: str, size: float, weight: int = 400, mono: bool = False, spacing: float = 0) -> float:
    if mono:
        return len(content) * (size * MONO_SCALE * MONO_ADVANCE + spacing)
    advances = METRICS["bold" if weight >= 600 else "regular"]
    total = sum(advances.get(character, UNKNOWN_ADVANCE) for character in content)
    return total * size + len(content) * spacing


def parse_words(content: str) -> list[Word]:
    words: list[Word] = []
    current: Word = []
    buffer = ""
    mono = False
    for character in content:
        if character == "`" or character == " ":
            if buffer:
                current.append((buffer, mono))
                buffer = ""
            if character == "`":
                mono = not mono
            elif current:
                words.append(current)
                current = []
        else:
            buffer += character
    if buffer:
        current.append((buffer, mono))
    if current:
        words.append(current)
    return words


def plain(content: str) -> str:
    return content.replace("`", "")


def word_width(word: Word, size: float, weight: int) -> float:
    return sum(measure(run, size, weight, mono) for run, mono in word)


def line_width(words: list[Word], size: float, weight: int = 400) -> float:
    spaces = max(len(words) - 1, 0) * measure(" ", size, weight)
    return sum(word_width(word, size, weight) for word in words) + spaces


def greedy_wrap(words: list[Word], max_width: float, size: float, weight: int) -> list[list[Word]]:
    lines: list[list[Word]] = []
    for word in words:
        if lines and line_width([*lines[-1], word], size, weight) * WRAP_SLACK <= max_width:
            lines[-1].append(word)
        else:
            lines.append([word])
    return lines


def wrap(content: str, max_width: float, size: float, weight: int = 400) -> list[list[Word]]:
    words = parse_words(content)
    lines = greedy_wrap(words, max_width, size, weight)
    narrowest, widest = 0.0, max_width
    while widest - narrowest > 1:
        middle = (narrowest + widest) / 2
        attempt = greedy_wrap(words, middle, size, weight)
        fits = max(line_width(line, size, weight) * WRAP_SLACK for line in attempt) <= middle
        if len(attempt) == len(lines) and fits:
            lines, widest = attempt, middle
        else:
            narrowest = middle
    return lines


def merge_runs(words: list[Word]) -> list[Run]:
    runs: list[Run] = []
    for index, word in enumerate(words):
        pieces = word if index == 0 else [(" ", False), *word]
        for content, mono in pieces:
            if runs and runs[-1][1] == mono:
                runs[-1] = (runs[-1][0] + content, mono)
            else:
                runs.append((content, mono))
    return runs


def text_line(
    palette: Palette,
    x: float,
    y: float,
    words: list[Word],
    size: float,
    colour: str,
    weight: int = 400,
    anchor: str = "start",
    spacing: float = 0,
) -> str:
    spans = []
    for content, mono in merge_runs(words):
        if mono:
            spans.append(f"<tspan font-family='{MONO}' font-size=\"{number(size * MONO_SCALE)}\">{escape(content)}</tspan>")
        else:
            spans.append(escape(content))
    attributes = [f'x="{number(x)}"', f'y="{number(y)}"', f'font-size="{number(size)}"']
    if weight != 400:
        attributes.append(f'font-weight="{weight}"')
    if anchor != "start":
        attributes.append(f'text-anchor="{anchor}"')
    if spacing:
        attributes.append(f'letter-spacing="{number(spacing)}"')
    return f'<text {" ".join(attributes)} xml:space="preserve"{palette.paint(colour)}>{"".join(spans)}</text>'


def text(
    palette: Palette,
    x: float,
    y: float,
    content: str,
    size: float,
    colour: str,
    weight: int = 400,
    anchor: str = "start",
    spacing: float = 0,
) -> str:
    return text_line(palette, x, y, parse_words(content), size, colour, weight, anchor, spacing)


def paragraph(
    palette: Palette,
    x: float,
    first_baseline: float,
    lines: list[list[Word]],
    size: float,
    leading: float,
    colour: str,
    anchor: str = "start",
) -> str:
    return "".join(
        text_line(palette, x, first_baseline + index * leading, line, size, colour, anchor=anchor)
        for index, line in enumerate(lines)
    )


def box(
    palette: Palette,
    x: float,
    y: float,
    width: float,
    height: float,
    radius: float,
    fill: str | None,
    stroke: str,
    dash: str | None = None,
) -> str:
    dash_part = f' stroke-dasharray="{dash}"' if dash else ""
    return (
        f'<rect x="{number(x + 0.5)}" y="{number(y + 0.5)}" width="{number(width - 1)}" height="{number(height - 1)}"'
        f' rx="{number(radius)}"{dash_part}{palette.paint(fill, stroke)}/>'
    )


def stroke_path(palette: Palette, commands: str, colour: str, width: float, cap: str = "round") -> str:
    return (
        f'<path d="{commands}" stroke-width="{number(width)}" stroke-linecap="{cap}" stroke-linejoin="round"'
        f"{palette.paint(None, colour)}/>"
    )


def disc(palette: Palette, x: float, y: float, radius: float, colour: str) -> str:
    return f'<circle cx="{number(x)}" cy="{number(y)}" r="{number(radius)}"{palette.paint(colour)}/>'


def ring(palette: Palette, x: float, y: float, radius: float, colour: str, width: float) -> str:
    return (
        f'<circle cx="{number(x)}" cy="{number(y)}" r="{number(radius)}" stroke-width="{number(width)}"'
        f"{palette.paint(None, colour)}/>"
    )


def document(width: int, height: float, title: str, description: str, body: str, adaptive: bool) -> str:
    rounded = int(round(height))
    backdrop = ""
    if adaptive:
        backdrop = adaptive_style() + f'<rect width="{width}" height="{rounded}" rx="8" class="f-canvas"/>'
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{rounded}" viewBox="0 0 {width} {rounded}"'
        f" font-family='{SANS}' role=\"img\" aria-labelledby=\"title description\">"
        f'<title id="title">{escape(title)}</title><desc id="description">{escape(description)}</desc>'
        f"{backdrop}{body}</svg>\n"
    )
