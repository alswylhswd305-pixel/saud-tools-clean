"""Test of contact_sheet.py on small made-up pictures (no game file is read). Prints ALL OK, exit code 0."""
import hashlib
import os
import sys
import tempfile

from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import contact_sheet as cs


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    d = tempfile.mkdtemp(prefix="contact_sheet_test_")
    colours = [(200, 0, 0), (0, 200, 0), (0, 0, 200)]
    paths = []
    for i, c in enumerate(colours):
        p = os.path.join(d, "in%d.png" % i)
        Image.new("RGB", (64, 36), c).save(p)
        paths.append(p)
    before = [sha(p) for p in paths]
    out = os.path.join(d, "sheets", "sheet.png")
    items = ["red=" + paths[0], "green=" + paths[1], "blue=" + paths[2]]

    # 1. three pictures, two per row -> 2 rows; each picture sits under its label strip
    assert cs.main([out, "--cols", "2", "--cell", "32x18"] + items) == 0
    with Image.open(out) as im:
        assert im.size == (64, 2 * (18 + cs.LABEL_H)), im.size
        centre = lambda col, row: im.getpixel((col * 32 + 16, row * (18 + cs.LABEL_H) + cs.LABEL_H + 9))
        assert centre(0, 0) == colours[0] and centre(1, 0) == colours[1] and centre(0, 1) == colours[2]
        assert centre(1, 1) == (16, 16, 16), "the empty cell is not background"
        strip = [im.getpixel((x, y)) for x in range(0, 32) for y in range(0, cs.LABEL_H)]
        assert any(px != (16, 16, 16) for px in strip), "no label text was drawn"
    print("OK sheet: 64x%d, pictures in reading order, label drawn" % (2 * (18 + cs.LABEL_H)))

    # 2. inputs are not modified
    assert [sha(p) for p in paths] == before
    print("OK inputs untouched")

    # 3. refuses: existing output, output = an input, bad item, missing picture
    assert cs.main([out] + items) == 2
    assert cs.main([paths[0]] + items) == 2
    assert cs.main([os.path.join(d, "x.png"), "no_equals_sign"]) == 2
    assert cs.main([os.path.join(d, "y.png"), "gone=" + os.path.join(d, "missing.png")]) == 2
    assert not os.path.exists(os.path.join(d, "x.png")) and not os.path.exists(os.path.join(d, "y.png"))
    assert [sha(p) for p in paths] == before
    print("OK refusals: existing output, output = input, bad item, missing picture")
    print("ALL OK (test files left in %s - nothing deleted)" % d)


if __name__ == "__main__":
    main()
