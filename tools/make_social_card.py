#!/usr/bin/env python3
"""Render the 1280x640 social preview card for the repository.

    python3 tools/make_social_card.py

Writes assets/social-preview.png. Upload it at GitHub Settings > General >
Social preview. Requires Pillow and macOS system fonts.
"""

import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "assets", "social-preview.png")

W, H = 1280, 640
SCALE = 2                      # render at 2x, downsample for clean edges

GROUND = (14, 19, 23)
SURFACE = (22, 29, 35)
LINE = (43, 55, 63)
INK = (228, 235, 240)
INK_2 = (173, 188, 199)
INK_3 = (120, 139, 152)
ACCENT = (75, 184, 182)
CRIT = (234, 139, 131)
HIGH = (217, 165, 86)
MED = (151, 175, 192)

COND = "/System/Library/Fonts/Avenir Next Condensed.ttc"
MONO = "/System/Library/Fonts/Menlo.ttc"


def font(path, size, index=0):
    return ImageFont.truetype(path, size * SCALE, index=index)


def tracked(draw, xy, text, fnt, fill, tracking=0):
    """Draw text with manual letter-spacing; returns the width drawn."""
    x, y = xy
    start = x
    for ch in text:
        draw.text((x, y), ch, font=fnt, fill=fill)
        x += draw.textlength(ch, font=fnt) + tracking * SCALE
    return x - start


def main():
    img = Image.new("RGB", (W * SCALE, H * SCALE), GROUND)
    d = ImageDraw.Draw(img)

    f_eyebrow = font(COND, 17, 2)
    f_title = font(COND, 96, 8)
    f_sub = font(COND, 29, 5)
    f_item = font(MONO, 14, 0)
    f_stat = font(COND, 44, 0)
    f_label = font(MONO, 13, 0)
    f_foot = font(MONO, 15, 0)

    m = 76 * SCALE                     # left margin
    right = (W - 76) * SCALE

    # severity rail: the same device the reference itself uses
    rail_x = 40 * SCALE
    bands = [(CRIT, 148), (HIGH, 256), (MED, 90)]
    top = 70 * SCALE
    for colour, h in bands:
        d.rectangle([rail_x, top, rail_x + 6 * SCALE, top + h * SCALE], fill=colour)
        top += h * SCALE

    tracked(d, (m, 70 * SCALE), "WINDOWS  /  DETECTION ENGINEERING REFERENCE",
            f_eyebrow, ACCENT, tracking=2.6)

    d.text((m - 4 * SCALE, 106 * SCALE), "The Evil Database", font=f_title, fill=INK)

    d.text((m, 234 * SCALE), "224 malicious behaviours. Mapped to MITRE ATT&CK.",
           font=f_sub, fill=INK_2)
    d.text((m, 272 * SCALE), "Each one with what normal looks like.",
           font=f_sub, fill=ACCENT)

    # what every entry carries
    d.rectangle([m, 332 * SCALE, right, 332 * SCALE + SCALE], fill=LINE)
    items = [
        ("What the behaviour is", INK_3),
        ("Why it is malicious, not merely unusual", INK_3),
        ("What to look for, and in which log source", INK_3),
        ("What normal looks like", ACCENT),
    ]
    iy = 352 * SCALE
    for text, colour in items:
        d.rectangle([m, iy + 6 * SCALE, m + 5 * SCALE, iy + 11 * SCALE], fill=colour)
        d.text((m + 16 * SCALE, iy), text, font=f_item, fill=colour)
        iy += 26 * SCALE

    # stat strip
    strip_top, strip_bot = 478 * SCALE, 572 * SCALE
    d.rectangle([m, strip_top, right, strip_bot], fill=SURFACE)
    d.rectangle([m, strip_top, right, strip_bot], outline=LINE, width=SCALE)

    stats = [("224", "BEHAVIOURS", INK), ("12", "ATT&CK TACTICS", INK),
             ("67", "CRITICAL", CRIT), ("116", "HIGH", HIGH), ("41", "MEDIUM", MED)]
    cell = (right - m) / len(stats)
    for i, (value, label, colour) in enumerate(stats):
        cx = m + i * cell + 22 * SCALE
        if i:
            d.rectangle([m + i * cell, strip_top, m + i * cell + SCALE, strip_bot], fill=LINE)
        d.text((cx, strip_top + 14 * SCALE), value, font=f_stat, fill=colour)
        tracked(d, (cx + 2 * SCALE, strip_top + 66 * SCALE), label, f_label, INK_3, tracking=1.6)

    d.text((m, 596 * SCALE), "github.com/GoldCyberCommand/windows-evil-database   /   MIT",
           font=f_foot, fill=INK_3)

    img.resize((W, H), Image.LANCZOS).save(OUT, "PNG", optimize=True)
    print("wrote", os.path.relpath(OUT, ROOT))


if __name__ == "__main__":
    main()
