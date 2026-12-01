"""Render docs/demo/session.json (a real recorded session) as docs/demo/demo.gif.

Only the typing animation is generated; every command and output line comes from
the recording. Font: DejaVu Sans Mono / Sans (free licence), from matplotlib.
Needs Pillow and matplotlib (dev only). Usage: python docs/demo/render_demo.py
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).parent
FONTS = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
MONO = ImageFont.truetype(str(FONTS / "DejaVuSansMono.ttf"), 15)
MONO_B = ImageFont.truetype(str(FONTS / "DejaVuSansMono-Bold.ttf"), 15)
CAP = ImageFont.truetype(str(FONTS / "DejaVuSans-Bold.ttf"), 22)
SMALL = ImageFont.truetype(str(FONTS / "DejaVuSans.ttf"), 14)

W, H = 960, 560
BG, WIN, BAR = "#0d1117", "#161b22", "#21262d"
TEXT, DIM, GREEN, YELLOW, BLUE = "#e6edf3", "#8b949e", "#3fb950", "#d29922", "#58a6ff"
LINE_H, PAD, TOP = 21, 22, 92          # terminal line height, inner padding, window top
MAX_LINES = (H - TOP - 44 - PAD) // LINE_H

CAPTIONS = {
    "ciscopktrewind pt watch R1": "1  Watch a router: every change is saved",
    "ciscopktrewind pt history R1": "3  Every state is kept",
    "ciscopktrewind pt restore R1": "4  Rewind, and prove it worked",
}


class Movie:
    def __init__(self):
        self.frames: list[tuple[Image.Image, int]] = []
        self.lines: list[tuple[str, str, bool]] = []      # (text, colour, bold)
        self.caption = ""
        self.inset: list[str] | None = None

    def frame(self, ms: int) -> None:
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.text((PAD + 6, 30), self.caption, font=CAP, fill=TEXT)
        d.rounded_rectangle((PAD, TOP - 30, W - PAD, H - PAD), 12, fill=WIN)
        d.rounded_rectangle((PAD, TOP - 30, W - PAD, TOP - 4), 12, fill=BAR)
        d.rectangle((PAD, TOP - 16, W - PAD, TOP - 4), fill=BAR)
        for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
            d.ellipse((PAD + 14 + i * 20, TOP - 23, PAD + 26 + i * 20, TOP - 11), fill=c)
        d.text((W // 2 - 60, TOP - 26), "Terminal", font=SMALL, fill=DIM)
        y = TOP + 8
        for text, colour, bold in self.lines[-MAX_LINES:]:
            self._line(d, PAD + 16, y, text, colour, bold)
            y += LINE_H
        if self.inset is not None:
            self._inset(d)
        if self.frames and self.frames[-1][0].tobytes() == img.tobytes():
            prev, t = self.frames[-1]
            self.frames[-1] = (prev, t + ms)
        else:
            self.frames.append((img, ms))

    def _line(self, d, x, y, text, colour, bold):
        if text.startswith("$ "):
            d.text((x, y), "$", font=MONO_B, fill=GREEN)
            d.text((x + 18, y), text[2:], font=MONO_B, fill=TEXT)
        else:
            d.text((x, y), text, font=MONO_B if bold else MONO, fill=colour)

    def _inset(self, d):
        x0, y0, x1 = W - 470, H - 210, W - 40
        d.rounded_rectangle((x0, y0, x1, H - 40), 10, fill="#0b0f14", outline=YELLOW, width=2)
        d.text((x0 + 14, y0 + 10), "Meanwhile, R1's CLI tab in Packet Tracer:", font=SMALL, fill=YELLOW)
        for i, ln in enumerate(self.inset[-6:]):
            d.text((x0 + 14, y0 + 36 + i * 20), ln, font=MONO, fill=TEXT)

    def type(self, command: str):
        self.lines.append(("$ ", TEXT, True))
        for i in range(0, len(command) + 1, 2):
            self.lines[-1] = ("$ " + command[:i], TEXT, True)
            self.frame(45)
        self.lines[-1] = ("$ " + command, TEXT, True)
        self.frame(450)

    def print(self, line: str, ms: int = 110):
        colour, bold = DIM, False
        if "verified" in line:
            colour, bold = GREEN, True
        elif "change(s)" in line or "starting point" in line:
            colour, bold = YELLOW, True
        elif line.startswith(("ID ", "To bring")):
            colour, bold = BLUE, True
        elif line.startswith("  "):
            colour = TEXT
        self.lines.append((line, colour, bold))
        self.frame(ms)


def build(session: dict) -> Movie:
    m = Movie()
    for step in session["steps"]:
        cmd = step["command"]
        m.caption = next((c for k, c in CAPTIONS.items() if cmd.startswith(k)), "")
        if m.lines:
            m.lines.append(("", DIM, False))
        m.type(cmd)
        out = step["output"].splitlines()
        if "student" in step:
            m.print(out[0]); m.print(out[1], 900)
            m.caption = "2  Meanwhile, a student breaks R1"
            m.inset = []
            m.frame(500)
            for prompt, typed in step["student"]:
                m.inset.append(prompt)
                for i in range(0, len(typed) + 1, 3):
                    m.inset[-1] = f"{prompt} {typed[:i]}"
                    m.frame(40)
                m.frame(260)
            m.frame(700)
            m.inset = None
            m.caption = "2  ...and ciscopktrewind saved it within a second"
            for ln in out[2:]:
                m.print(ln, 300)
            m.frame(2200)
        else:
            for ln in out:
                m.print(ln)
            m.frame(2600 if "verified" in step["output"] else 1800)
    # End card
    m.caption = ""
    end = Image.new("RGB", (W, H), BG)
    logo = Image.open(HERE.parent / "brand" / "logo-256.png").convert("RGBA").resize((180, 180), Image.LANCZOS)
    end.paste(logo, ((W - 180) // 2, 120), logo)
    d = ImageDraw.Draw(end)
    for text, font, colour, y in (("ciscopktrewind", CAP, TEXT, 320), ("Undo for Cisco IOS configs", SMALL, DIM, 356),
                                  ("github.com/djhizon/ciscopktrewind", SMALL, BLUE, 390)):
        tw = d.textlength(text, font=font)
        d.text(((W - tw) / 2, y), text, font=font, fill=colour)
    m.frames.append((end, 3000))
    return m


def main() -> None:
    session = json.loads((HERE / "session.json").read_text())
    m = build(session)
    frames = [f.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for f, _ in m.frames]
    out = HERE / "demo.gif"
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=[t for _, t in m.frames],
                   loop=0, optimize=True)
    total = sum(t for _, t in m.frames) / 1000
    print(f"wrote {out} ({out.stat().st_size / 1e6:.2f} MB, {len(frames)} frames, {total:.1f} s)")


if __name__ == "__main__":
    main()
