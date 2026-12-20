# README graphics

`build.py` draws the three graphics in the project README from the text in `graphics.json`: the banner, the guide to the lists and the diagram of the weekly build. It writes each graphic as three SVG files.

| File | Used when |
| --- | --- |
| `<name>-light.<hash>.svg`, `<name>-dark.<hash>.svg` | The screen is 768px wide or wider. The graphic is 840px wide, and the `<picture>` block picks light or dark. |
| `<name>-narrow.<hash>.svg` | The screen is narrower than 768px. The graphic is 360px wide and stacks its parts, so the text stays readable on a phone. The file holds both colour schemes, and a media query inside it shows the one the browser prefers. |

The script also rewrites the `<picture>` block between the `graphic:<name>:start` and `graphic:<name>:end` markers in `../../README.md`, including the alt text, which it builds from the same data. Each `<source>` uses one simple media query.

Each filename carries an eight-character hash of its content, and the script deletes the previous files. GitHub and browsers cache an image under its URL, so a changed graphic needs a new URL to show up straight away.

## Change a graphic

1. Edit the text in `graphics.json`, or the drawing code for a change to the layout.
2. Run `uv run .github/readme/build.py` from the repository root. The script needs only the Python standard library.
3. Open the new SVG files in a browser in both colour schemes and check that no text is clipped.
4. Commit the changed SVG files and `README.md` together.

The weekly build never runs this script. It edits only the domain counts and the date in `README.md`, so keep every number that changes out of the graphics.

## Files

| File | What it holds |
| --- | --- |
| `graphics.json` | The text of every graphic. Backticks mark text set in the monospace font. |
| `build.py` | The entry point. It writes the SVG files and updates `README.md`. |
| `banner.py`, `guide.py`, `pipeline.py` | The layout of each graphic, in a wide and a narrow form. |
| `cards.py`, `motif.py`, `svg.py` | The shared cards, the lines and ring, and the SVG and text helpers. |
| `font-metrics.json` | The width of each ASCII character in ems. |

## Limits

- GitHub shows these files through `<img>`, which runs no scripts and loads no fonts or images from outside the file. The text uses GitHub's system font stack, so each reader's own font draws it.
- The script cannot measure text, so it wraps lines with the widths in `font-metrics.json` plus 2%. Each width is the larger of Segoe UI and Liberation Sans, which has the metrics of Arial and Helvetica, measured in Chromium. A wider font can still overrun a tight line, so leave room at the end of a line.
- The colours are GitHub's own text, border and background colours for its light and dark themes. In Chromium, the media query inside the narrow file follows the colour scheme of the page, so it matches a theme chosen in GitHub's settings. Other browsers may follow the system setting, so the narrow file paints its own background and stays readable when the two differ.
