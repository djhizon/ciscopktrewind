"""Generate docs/brand/logo.svg as a macOS-style app icon.

A white squircle tile (Apple's 1024 icon grid: 824 px body, continuous corners,
soft drop shadow) holding a black disc crowded with white 1s and 0s, ringed by a
thick green arrow running counter-clockwise (rewind), tip at the top pointing left.
The arrowhead is a sharp straight-edged triangle and the tail is cut flat.

Deterministic (fixed seed), so re-running gives the same file. Usage:
    python docs/brand/make_logo.py
"""

import math
import random
from pathlib import Path

SIZE = 1024
CX = CY = SIZE / 2
TILE = 824                      # Apple's macOS icon body on a 1024 canvas
TILE_N = 5.0                    # superellipse exponent: continuous, Apple-like corners
DISC_R = 226                    # black disc with the bits
RING_R = 290                    # centre line of the arrow
RING_W = 64                     # shaft thickness at the tail (the head is much bigger: it's the highlight)
RING_W_HEAD = 64                # shaft thickness where it meets the head (= RING_W: even shaft, the chosen look)
TAPER_FROM = 0.4                # first 40% of the shaft (from the tail) stays uniform, then it widens
HEAD_AT_DEG = -90               # shaft ends at the very top, where the ring runs straight left
TAIL_GAP = 14                   # the thin white gap left between the tail and the arrowhead
HEAD_LEN = 176                  # each of the two merged heads, tip to base
HEAD_OUT = 106                  # head reach above the shaft's centre line (limited by the tile edge)
HEAD_IN = 150                   # head reach below it, over the top of the disc
FONT = "'SF Mono', ui-monospace, Menlo, Monaco, Consolas, monospace"
# Arrow colours: Apple system green, light at the top of the arrow, deeper at the bottom.
GREEN_TOP, GREEN_BOTTOM = "#4CD964", "#1FA34A"
DEEP_TOP, DEEP_BOTTOM = "#36B652", "#178A3C"     # the head underneath, a shade deeper
GRAD_TOP = CY - RING_R - HEAD_OUT                # gradient spans the whole arrow, top to bottom
GRAD_BOTTOM = CY + RING_R + RING_W / 2


def point(deg: float, r: float) -> tuple[float, float]:
    a = math.radians(deg)
    return CX + r * math.cos(a), CY + r * math.sin(a)


def squircle_path() -> str:
    """|x|^n + |y|^n = a^n, sampled finely enough to look continuous."""
    a = TILE / 2
    pts = []
    for i in range(720):
        t = 2 * math.pi * i / 720
        c, s = math.cos(t), math.sin(t)
        x = a * math.copysign(abs(c) ** (2 / TILE_N), c)
        y = a * math.copysign(abs(s) ** (2 / TILE_N), s)
        pts.append(f"{CX + x:.1f},{CY + y:.1f}")
    return "M " + " L ".join(pts) + " Z"


def digits() -> str:
    """Rows of 1s and 0s set like Terminal.app: SF Mono Regular, natural monospace
    advance (no stretching), terminal line height, plain white on black."""
    rng = random.Random(1983)
    size = 32
    advance = size * 0.6            # SF Mono's character width is 0.6 em
    line_h = size * 1.19            # Terminal's line height, measured from a screenshot
    cols = int(2 * DISC_R / advance) + 3
    rows = []
    y = CY - DISC_R + line_h * 0.8
    while y < CY + DISC_R + line_h:
        line = "".join(rng.choice("01") for _ in range(cols))
        rows.append(f'<text x="{CX - DISC_R - advance:.1f}" y="{y:.1f}">{line}</text>')
        y += line_h
    return (
        f'<g clip-path="url(#disc)" fill="#FFFFFF" font-family="{FONT}" font-size="{size}" '
        'font-weight="400" xml:space="preserve">' + "".join(rows) + "</g>"
    )


def arrow() -> str:
    x1, y1 = point(HEAD_AT_DEG, RING_R)
    head = head_points(x1, y1)
    start = tail_angle(head)
    # The shaft as one filled shape: the inner edge stays on a circle (so the white
    # ring around the disc is even), the outer edge moves out as it nears the head.
    # The tail is cut straight across.
    inner_r = RING_R - RING_W / 2
    n = 360
    outer, inner = [], []
    for i in range(n + 1):
        s = i / n                                    # 0 at the tail, 1 at the head
        deg = start - s * (start - HEAD_AT_DEG)      # counter-clockwise = decreasing angle
        outer.append(point(deg, inner_r + shaft_width(s)))
        inner.append(point(deg, inner_r))
    shaft_pts = outer + inner[::-1]
    right_head, left_head = head_triangles(x1, y1)
    # Two heads, not one silhouette. The right head (on the shaft) sits on top and
    # casts a soft shadow left onto the left head, which is a shade deeper: the
    # arrow's tip comes forward with an echo behind it. One calm gradient for the
    # whole arrow; the arrow floats a little above the tile, like a macOS glyph.
    return (
        '<g filter="url(#arrowshadow)">'
        + polygon(shaft_pts, "url(#green)")
        + polygon(left_head, "url(#greendeep)")
        + polygon(right_head, "url(#green)", 'filter="url(#headshadow)"')
        + "</g>"
    )


def polygon(pts: list[tuple[float, float]], fill: str, extra: str = "") -> str:
    """A filled polygon; no stroke unless `extra` brings its own."""
    if "stroke=" not in extra:
        extra = f'stroke="none" {extra}'
    points = " ".join(f"{px:.1f},{py:.1f}" for px, py in pts)
    return f'<polygon points="{points}" fill="{fill}" {extra.strip()}/>'


def shaft_width(s: float) -> float:
    """Uniform RING_W along the tail end, then a smooth widening to RING_W_HEAD at the head."""
    t = max(0.0, min(1.0, (s - TAPER_FROM) / (1 - TAPER_FROM)))
    ease = t * t * (3 - 2 * t)                       # smoothstep: no visible kink where it starts
    return RING_W + (RING_W_HEAD - RING_W) * ease


def tail_angle(head: list[tuple[float, float]]) -> float:
    """Run the tail as far round as it can go while staying TAIL_GAP away from the head."""
    def gap(start: float) -> float:
        best = math.inf
        for i in range(41):                               # the last 20 degrees of shaft behind the tail
            deg = start - i * 0.5
            for j in range(9):                            # across the shaft's width
                r = RING_R - RING_W / 2 + RING_W * j / 8
                best = min(best, distance_to_polygon(point(deg, r), head))
        return best

    start = HEAD_AT_DEG + 200.0
    while start < HEAD_AT_DEG + 359.0 and gap(start + 0.25) >= TAIL_GAP:
        start += 0.25
    return start


def distance_to_polygon(p: tuple[float, float], poly: list[tuple[float, float]]) -> float:
    """0 inside the polygon, else the distance to its nearest edge."""
    x, y = p
    inside = False
    for (ax, ay), (bx, by) in zip(poly, poly[1:] + poly[:1]):
        if (ay > y) != (by > y) and x < ax + (y - ay) * (bx - ax) / (by - ay):
            inside = not inside
    if inside:
        return 0.0
    best = math.inf
    for (ax, ay), (bx, by) in zip(poly, poly[1:] + poly[:1]):
        dx, dy = bx - ax, by - ay
        t = max(0.0, min(1.0, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
        best = min(best, math.hypot(x - (ax + t * dx), y - (ay + t * dy)))
    return best


def head_triangles(x: float, y: float) -> tuple[list, list]:
    """The two heads as separate triangles: (back, attached to the shaft; front, leading)."""
    L = HEAD_LEN
    h = (HEAD_OUT + HEAD_IN) / 2
    mid = y + (HEAD_IN - HEAD_OUT) / 2
    xa = x + 2                                # tuck under the shaft so no seam shows
    xb = x - L * (1 - 0.4)                    # same 40% overlap as head_points
    back = [(xa - L, mid), (xa, mid - h), (xa, mid + h)]
    front = [(xb - L, mid), (xb, mid - h), (xb, mid + h)]
    return back, front


def head_points(x: float, y: float) -> list[tuple[float, float]]:
    """One straight-edged ⏪ outline pointing left, its base centred on (x, y).

    Two arrowheads that overlap, drawn as a single outline (their union): the
    only trace of the second head is a notch, so the arrow reads as one piece.
    """
    L = HEAD_LEN
    h = (HEAD_OUT + HEAD_IN) / 2              # half the head's height
    mid = y + (HEAD_IN - HEAD_OUT) / 2        # its centre: lower than the shaft's, toward the disc
    overlap = 0.4                             # fraction of a head hidden under the next one
    step = L * (1 - overlap)                  # distance between the two bases
    back = 2                                  # tuck under the shaft so no seam shows
    xa = x + back                             # base of the head on the shaft
    xb = x - step                             # base of the leading head
    notch = h * overlap                       # where the first head's edge meets the second base
    return [
        (xb - L, mid),                        # leading tip
        (xb, mid - h), (xb, mid - notch),     # leading head, top, then into the notch
        (xa, mid - h), (xa, mid + h),         # back head's base, against the shaft
        (xb, mid + notch), (xb, mid + h),     # notch, then leading head bottom
    ]


def svg() -> str:
    tile = squircle_path()
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}" width="{SIZE}" height="{SIZE}" '
        'role="img" aria-label="ciscopktrewind logo"><title>ciscopktrewind</title>'
        "<defs>"
        '<linearGradient id="tile" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="#FFFFFF"/><stop offset="1" stop-color="#EDEDF2"/></linearGradient>'
        # macOS-style object shading: one calm two-stop gradient, lighter at the top,
        # in canvas space so the shaft and the top head are one continuous surface.
        f'<linearGradient id="green" x1="0" y1="{GRAD_TOP:.0f}" x2="0" y2="{GRAD_BOTTOM:.0f}" '
        'gradientUnits="userSpaceOnUse">'
        f'<stop offset="0" stop-color="{GREEN_TOP}"/><stop offset="1" stop-color="{GREEN_BOTTOM}"/>'
        '</linearGradient>'
        # The head underneath: the same gradient, a shade deeper.
        f'<linearGradient id="greendeep" x1="0" y1="{GRAD_TOP:.0f}" x2="0" y2="{GRAD_BOTTOM:.0f}" '
        'gradientUnits="userSpaceOnUse">'
        f'<stop offset="0" stop-color="{DEEP_TOP}"/><stop offset="1" stop-color="{DEEP_BOTTOM}"/>'
        '</linearGradient>'
        # The top (right) head's shadow falls left, onto the head underneath.
        '<filter id="headshadow" x="-30%" y="-30%" width="160%" height="160%">'
        '<feDropShadow dx="-8" dy="2" stdDeviation="5" flood-color="#0A4F22" flood-opacity="0.4"/></filter>'
        # The whole arrow floats slightly above the tile.
        '<filter id="arrowshadow" x="-20%" y="-20%" width="140%" height="140%">'
        '<feDropShadow dx="0" dy="8" stdDeviation="9" flood-color="#000000" flood-opacity="0.22"/></filter>'
        '<filter id="shadow" x="-20%" y="-20%" width="140%" height="140%">'
        '<feDropShadow dx="0" dy="12" stdDeviation="14" flood-color="#000000" flood-opacity="0.28"/></filter>'
        f'<clipPath id="disc"><circle cx="{CX}" cy="{CY}" r="{DISC_R}"/></clipPath>'
        "</defs>"
        f'<path d="{tile}" fill="url(#tile)" filter="url(#shadow)"/>'
        f'<path d="{tile}" fill="none" stroke="#000000" stroke-opacity="0.08" stroke-width="2"/>'
        f'<circle cx="{CX}" cy="{CY}" r="{DISC_R}" fill="#000000"/>'
        + digits() + arrow() + "</svg>\n"
    )


if __name__ == "__main__":
    out = Path(__file__).with_name("logo.svg")
    out.write_text(svg())
    print(f"wrote {out}")
