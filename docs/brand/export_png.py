"""Export logo.svg to transparent PNGs (1024, 512, 256, 128, 64).

macOS's SVG renderer (qlmanage) always paints white behind the image, which shows
as a white square on dark pages. We know the tile's exact shape (the superellipse
make_logo.py draws), so the background is removed exactly, not guessed:
  - inside the tile: pixels kept as rendered, opaque;
  - outside it there is only white plus the black drop shadow, so each pixel's
    darkness becomes the shadow's opacity (pure black at that alpha);
  - on the tile's edge: alpha = how much of the pixel the tile covers (4x4 samples).

Needs Pillow (dev only, not a dependency of ciscopktrewind). Usage:
    python docs/brand/make_logo.py && python docs/brand/export_png.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import make_logo as logo  # noqa: E402  (geometry: SIZE, CX, CY, TILE, TILE_N)

SIZES = (1024, 512, 256, 128, 64)
SUB = 4                                    # sub-samples per pixel side on the edge


def inside(x: float, y: float) -> bool:
    a = logo.TILE / 2
    return abs((x - logo.CX) / a) ** logo.TILE_N + abs((y - logo.CY) / a) ** logo.TILE_N <= 1.0


def coverage(px: int, py: int) -> float:
    hits = sum(inside(px + (i + 0.5) / SUB, py + (j + 0.5) / SUB) for i in range(SUB) for j in range(SUB))
    return hits / (SUB * SUB)


def render_white(svg: Path) -> Image.Image:
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["qlmanage", "-t", "-s", str(logo.SIZE), "-o", tmp, str(svg)],
                       check=True, capture_output=True)
        img = Image.open(Path(tmp) / f"{svg.name}.png").convert("RGB")
        img.load()
    if img.size != (logo.SIZE, logo.SIZE):
        raise SystemExit(f"unexpected render size {img.size}")
    return img


def make_transparent(white: Image.Image) -> Image.Image:
    out = Image.new("RGBA", white.size)
    src, dst = white.load(), out.load()
    n = logo.SIZE
    for y in range(n):
        for x in range(n):
            r, g, b = src[x, y]
            cov = coverage(x, y) if _near_edge(x, y) else (1.0 if inside(x + 0.5, y + 0.5) else 0.0)
            shadow = max(0, 255 - (r + g + b) // 3)          # darkness outside = shadow opacity
            if shadow < 2:
                shadow = 0                                   # renderer noise, not shadow
            if cov >= 1.0:
                dst[x, y] = (r, g, b, 255)
            elif cov <= 0.0:
                dst[x, y] = (0, 0, 0, shadow)
            else:
                dst[x, y] = (r, g, b, max(int(round(cov * 255)), shadow))
    return out


def _near_edge(x: int, y: int) -> bool:
    corners = [inside(x + dx, y + dy) for dx in (0, 1) for dy in (0, 1)]
    return any(corners) and not all(corners)


def main() -> None:
    svg = HERE / "logo.svg"
    big = make_transparent(render_white(svg))
    for size in SIZES:
        img = big if size == logo.SIZE else big.resize((size, size), Image.LANCZOS)
        img.save(HERE / f"logo-{size}.png", optimize=True)
        print(f"wrote logo-{size}.png")


if __name__ == "__main__":
    main()
