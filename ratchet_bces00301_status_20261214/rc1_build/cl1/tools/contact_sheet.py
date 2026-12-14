"""contact_sheet.py -- put several screenshots side by side in ONE new picture, each with a text label above it.

  python tools\\contact_sheet.py OUT.png [--cols 4] [--cell 480x270] "LABEL=PATH.png" ["LABEL=PATH.png" ...]

Used to compare the same scene across runs (for example lifted SPU code against the interpreter) with one look.
* Every input picture is resized to --cell and pasted in reading order, --cols pictures per row.
* The label (English, plain ASCII is safest: the default PIL font has no Arabic) is drawn above its picture.
* Read-only for the inputs. OUT is a new file: the tool refuses to write over an existing file or over an input.
Needs Pillow (already installed). Own code (Claude, 2026-12-07). Test: test_contact_sheet.py
"""
import argparse
import os
import sys

from PIL import Image, ImageDraw

LABEL_H = 18


def parse_cell(text):
    w, h = text.lower().split("x")
    w, h = int(w), int(h)
    if w < 16 or h < 16:
        raise ValueError("cell too small: %s" % text)
    return w, h


def parse_items(args):
    items = []
    for a in args:
        if "=" not in a:
            raise ValueError("item is not LABEL=PATH: %r" % a)
        label, path = a.split("=", 1)
        items.append((label, path))
    return items


def make_sheet(items, cols, cell):
    """items = [(label, path)] -> PIL image. Rows are as many as needed."""
    if not items:
        raise ValueError("no pictures given")
    w, h = cell
    rows = (len(items) + cols - 1) // cols
    sheet = Image.new("RGB", (cols * w, rows * (h + LABEL_H)), "#101010")
    draw = ImageDraw.Draw(sheet)
    for i, (label, path) in enumerate(items):
        x, y = (i % cols) * w, (i // cols) * (h + LABEL_H)
        with Image.open(path) as im:
            sheet.paste(im.convert("RGB").resize((w, h), Image.LANCZOS), (x, y + LABEL_H))
        draw.text((x + 4, y + 3), label, fill="white")
    return sheet


def main(argv=None):
    ap = argparse.ArgumentParser(description="several screenshots side by side in one new picture")
    ap.add_argument("out")
    ap.add_argument("items", nargs="+", help="LABEL=PATH.png")
    ap.add_argument("--cols", type=int, default=4)
    ap.add_argument("--cell", default="480x270", help="size of one picture on the sheet, WxH")
    a = ap.parse_args(argv)
    try:
        items = parse_items(a.items)
        cell = parse_cell(a.cell)
        if a.cols < 1:
            raise ValueError("--cols must be 1 or more")
        out = os.path.abspath(a.out)
        if os.path.exists(out):
            raise ValueError("output exists already (nothing is overwritten): %s" % out)
        if any(os.path.abspath(p) == out for _, p in items):
            raise ValueError("output is one of the inputs")
        sheet = make_sheet(items, a.cols, cell)
    except (ValueError, OSError) as e:
        print("contact_sheet: " + str(e), file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(out), exist_ok=True)
    sheet.save(out)
    print("wrote %s  %dx%d  (%d pictures, %d per row)" % (out, sheet.size[0], sheet.size[1], len(items), a.cols))
    return 0


if __name__ == "__main__":
    sys.exit(main())
