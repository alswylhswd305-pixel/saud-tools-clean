# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Read-only PPC64 disassembly of one function (or a range) from the side EBOOT copy.

Usage (venv python that already has capstone, BSD):
  python -I fdis.py 0x006FE358            # whole funcmap body (push3 row end)
  python -I fdis.py 0x006FE358 0x006FE400 # explicit range
Marks branch targets with '>' and shows the push3 state of call targets.
"""
import bisect, json, os, struct, sys

FORGE = os.path.expandvars(r"%SAUD_WORK_DIR%\saud_ps3_forge")
ELF = os.environ.get("SAUD_ELF") or (FORGE + r"\side_4tool_json_stage_20261213\EBOOT_side_copy.elf")   # SAUD_ELF = your own decrypted EBOOT.elf
P3 = FORGE + r"\side_overnight_20261213\push3\funcmap_result_push3.json"
CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cache", "push3_index.json")


class Img:
    def __init__(self, path=ELF):
        with open(path, "rb") as f:
            self.d = f.read()
        d = self.d
        phoff = struct.unpack(">Q", d[0x20:0x28])[0]
        n = struct.unpack(">H", d[0x38:0x3A])[0]
        self.segs = []
        for i in range(n):
            o = phoff + 56 * i
            t, fl, off, va, pa, fs, ms, al = struct.unpack(">IIQQQQQQ", d[o:o + 56])
            if t == 1 and fs:
                self.segs.append((va, va + fs, off, fl))

    def read(self, a, n):
        for va, end, off, fl in self.segs:
            if va <= a and a + n <= end:
                return self.d[off + a - va:off + a - va + n]
        return None

    def u32(self, a):
        r = self.read(a, 4)
        return struct.unpack(">I", r)[0] if r else None

    def cstr(self, a, n=120):
        r = self.read(a, n) or b""
        s = r.split(b"\0")[0]
        if len(s) >= 3 and all(32 <= c < 127 or c in (9, 10) for c in s):
            return s.decode("latin1")
        return None


def push3_index():
    """addr -> (end, state, name) ; cached copy in our own side folder (built once from the read-only map)."""
    if os.path.exists(CACHE):
        return {int(k, 16): tuple(v) for k, v in json.load(open(CACHE)).items()}
    rows = json.load(open(P3, encoding="utf-8"))["rows"]
    idx = {r["addr"]: (int(r["end"], 16), r["state"], r.get("name") or "") for r in rows}
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    json.dump(idx, open(CACHE, "w"))
    return {int(k, 16): v for k, v in idx.items()}


def main():
    import capstone
    a = int(sys.argv[1], 16)
    idx = push3_index()
    starts = sorted(idx)
    e = int(sys.argv[2], 16) if len(sys.argv) > 2 else idx[a][0]
    img = Img()
    cs = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)
    tg = set()
    ins = []
    for p in range(a, e, 4):                      # word by word: inline jump tables / data do not stop the listing
        one = list(cs.disasm(img.read(p, 4) or b"", p))
        if one:
            ins.append(one[0])
        else:
            class _D:                                  # data word
                pass
            d_ = _D(); d_.address = p; d_.bytes = img.read(p, 4) or b"\0\0\0\0"; d_.mnemonic = ".long"
            d_.op_str = "0x%08X" % struct.unpack(">I", d_.bytes)[0]
            ins.append(d_)
    for i in ins:
        if i.mnemonic.startswith("b") and i.op_str:
            try:
                tg.add(int(i.op_str.split(",")[-1].strip(), 16))
            except ValueError:
                pass
    for i in ins:
        extra = ""
        if i.mnemonic.startswith("b") and i.op_str:
            try:
                t = int(i.op_str.split(",")[-1].strip(), 16)
                if not (a <= t < e):
                    k = bisect.bisect_right(starts, t) - 1
                    if k >= 0 and t < idx[starts[k]][0]:
                        s = starts[k]
                        extra = "   ; -> %08X %s %s" % (s, idx[s][1], idx[s][2][:60])
            except ValueError:
                pass
        w = struct.unpack(">I", i.bytes)[0]
        print("%s%08X  %08X  %-8s %s%s" % (">" if i.address in tg else " ", i.address, w, i.mnemonic, i.op_str, extra))


if __name__ == "__main__":
    main()
