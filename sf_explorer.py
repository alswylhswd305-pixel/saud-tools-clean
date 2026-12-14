# Copyright (c) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Saud-Commercial
"""sf_explorer.py -- SAUD Source Code Explorer: index + query the recompiled PS3 game code (generic PPU part).

  python sf_explorer.py index                     build sfauto/explorer/index.db from port/recompiled/*.cpp + the EBOOT
  python sf_explorer.py func  0x00012340          where it is, size, callers, callees, TOC data it reads
  python sf_explorer.py callers 0x00012340 [--depth 3]   call tree upwards
  python sf_explorer.py callees 0x00012340 [--depth 2]   call tree downwards
  python sf_explorer.py str   "Chapter"           functions whose TOC entries point at strings containing the text
  python sf_explorer.py toc   0x5DB8              functions reading TOC slot r2+0x5DB8 (and what the slot points at)
  python sf_explorer.py addr  0x00100000          functions reaching this data address through a TOC pointer (+-64 KB)
  python sf_explorer.py big   [N]                 biggest functions (lines) -- hot-path / bottleneck candidates
  python sf_explorer.py note  0x00012340 "text" [--verified]   store a finding in the knowledge base
  python sf_explorer.py notes [text]              list findings (VERIFIED vs ASSUMED)

Index (SQLite, stdlib only): funcs(addr,file,line,nlines), calls(caller,callee,ret), toc(func,off,target,kind,text),
notes(addr,text,verified,ts). Generic: any ps3recomp lift with `void func_XXXXXXXX(ppu_context* ctx)` functions and
r2-relative TOC loads; the EBOOT path and TOC base are read from arguments/config below.
"""
import argparse, glob, os, re, sqlite3, struct, sys, time
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.abspath(os.environ.get("SAUD_WORKSPACE") or (os.path.join(HERE, "..", "..") if os.path.basename(os.path.dirname(HERE)).lower() == "sfauto" else HERE))
SRC = os.path.join(ROOT, "port", "recompiled")
ELF = r"<EBOOT_ELF>"
DB = os.path.join(ROOT, "sfauto", "explorer", "index.db")
RX_FN = re.compile(r"^void func_([0-9A-F]{8})\(ppu_context\* ctx\) \{")
RX_CALL = re.compile(r"(?:ctx->lr = 0x([0-9A-F]{8}); )?func_([0-9A-F]{8})\(ctx\)")
RX_TOC = re.compile(r"vm_read(32|64)\(ctx->gpr\[2\] \+ (-?0x[0-9A-F]+)\)")

def scan(path):
    funcs, calls, tocs = [], [], []
    cur = None; start = 0; n = 0
    with open(path, encoding="latin1") as f:
        for n, l in enumerate(f, 1):
            if l.startswith("void func_"):
                m = RX_FN.match(l)
                if m:
                    if cur: funcs.append((cur, os.path.basename(path), start, n - start))
                    cur = int(m.group(1), 16); start = n; continue
            if cur is None: continue
            if "func_" in l:
                for m in RX_CALL.finditer(l): calls.append((cur, int(m.group(2), 16), int(m.group(1), 16) if m.group(1) else 0))
            if "gpr[2] +" in l:
                for m in RX_TOC.finditer(l): tocs.append((cur, int(m.group(2), 16)))
    if cur: funcs.append((cur, os.path.basename(path), start, n - start + 1))
    return funcs, calls, tocs

class Elf:
    def __init__(s, p):
        s.b = open(p, "rb").read(); b = s.b
        phoff = struct.unpack_from(">Q", b, 0x20)[0]; n = struct.unpack_from(">H", b, 0x38)[0]; s.segs = []
        for i in range(n):
            t, _, off, va, _, fs, ms, _ = struct.unpack_from(">IIQQQQQQ", b, phoff + i * 0x38)
            if t == 1 and fs: s.segs.append((va, off, fs))
        e = struct.unpack_from(">Q", b, 0x18)[0]; o = s.off(e); s.toc = struct.unpack_from(">I", b, o + 4)[0] if o else 0
    def off(s, va):
        for v, o, fs in s.segs:
            if v <= va < v + fs: return o + va - v
    def u32(s, va):
        o = s.off(va); return struct.unpack_from(">I", s.b, o)[0] if o is not None else None
    def cstr(s, va):
        o = s.off(va)
        if o is None: return None
        e = s.b.find(b"\0", o, o + 200)
        t = s.b[o:e] if e > o else b""
        return t.decode("latin1") if len(t) >= 3 and all(32 <= c < 127 or c in (9, 10) for c in t) else None

def db():
    os.makedirs(os.path.dirname(DB), exist_ok=True); c = sqlite3.connect(DB)
    c.executescript("""create table if not exists funcs(addr int primary key, file text, line int, nlines int);
    create table if not exists calls(caller int, callee int, ret int);
    create table if not exists toc(func int, off int, target int, kind text, text text);
    create table if not exists notes(addr int, text text, verified int, ts text);
    create index if not exists i_callee on calls(callee); create index if not exists i_caller on calls(caller);
    create index if not exists i_toc on toc(off); create index if not exists i_tt on toc(target); create index if not exists i_tf on toc(func);""")
    return c

def index():
    t0 = time.time(); files = sorted(glob.glob(os.path.join(SRC, "ppu_recomp_[0-9][0-9][0-9].cpp")))
    with ProcessPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex: res = list(ex.map(scan, files))
    c = db(); c.execute("delete from funcs"); c.execute("delete from calls"); c.execute("delete from toc")
    elf = Elf(ELF); tocv = {}
    for fs, cs, ts in res:
        c.executemany("insert or replace into funcs values(?,?,?,?)", fs); c.executemany("insert into calls values(?,?,?)", cs)
        rows = []
        for fn, off in set(ts):
            if off not in tocv:
                v = elf.u32(elf.toc + off); s = elf.cstr(v) if v else None
                tocv[off] = (v, "string" if s else ("code" if v and v < 0x7F0000 else "data"), s)
            v, k, s = tocv[off]; rows.append((fn, off, v, k, s))
        c.executemany("insert into toc values(?,?,?,?,?)", rows)
    c.commit()
    nf, nc, nt = (c.execute(f"select count(*) from {t}").fetchone()[0] for t in ("funcs", "calls", "toc"))
    print(f"indexed {len(files)} files: {nf} functions, {nc} call sites, {nt} TOC refs (TOC base 0x{elf.toc:X}) in {time.time() - t0:.0f} s -> {DB}")

def h(x): return int(x, 0)
def name(a): return f"func_{a:08X}"
def tree(c, a, depth, up, seen=None, ind=0):
    seen = seen or set()
    q = "select distinct caller from calls where callee=?" if up else "select distinct callee from calls where caller=?"
    for (b,) in c.execute(q, (a,)).fetchall():
        print("  " * ind + ("<- " if up else "-> ") + name(b) + (" (seen)" if b in seen else ""))
        if b not in seen and ind + 1 < depth: seen.add(b); tree(c, b, depth, up, seen, ind + 1)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("cmd"); ap.add_argument("arg", nargs="?"); ap.add_argument("text", nargs="?")
    ap.add_argument("--depth", type=int, default=2); ap.add_argument("--verified", action="store_true"); a = ap.parse_args()
    if a.cmd == "index": return index()
    c = db()
    if a.cmd == "func":
        x = h(a.arg); r = c.execute("select * from funcs where addr<=? order by addr desc limit 1", (x,)).fetchone()
        if not r: return print("no function")
        print(f"{name(r[0])}  {r[1]}:{r[2]}  {r[3]} lines" + ("" if r[0] == x else f"  (0x{x:08X} is inside)"))
        print("callers:", ", ".join(name(b) for (b,) in c.execute("select distinct caller from calls where callee=?", (r[0],))) or "-")
        print("callees:", ", ".join(name(b) for (b,) in c.execute("select distinct callee from calls where caller=?", (r[0],))) or "-")
        for off, v, k, s in c.execute("select distinct off,target,kind,text from toc where func=? order by off", (r[0],)):
            print(f"  toc r2{off:+#x} -> 0x{(v or 0):08X} {k} {repr(s) if s else ''}")
        for t, v, ts in c.execute("select text,verified,ts from notes where addr=?", (r[0],)): print(f"  NOTE [{'VERIFIED' if v else 'ASSUMED'}] {t} ({ts})")
    elif a.cmd in ("callers", "callees"): print(name(h(a.arg))); tree(c, h(a.arg), a.depth, a.cmd == "callers")
    elif a.cmd == "str":
        for fn, v, s in c.execute("select distinct func,target,text from toc where kind='string' and text like ? order by func", (f"%{a.arg}%",)):
            print(f"{name(fn)}  -> 0x{v:08X} {s!r}")
    elif a.cmd == "toc":
        for fn, v, k, s in c.execute("select distinct func,target,kind,text from toc where off=?", (h(a.arg),)): print(f"{name(fn)} -> 0x{(v or 0):08X} {k} {s or ''}")
    elif a.cmd == "addr":
        x = h(a.arg)
        for fn, off, v in c.execute("select distinct func,off,target from toc where target between ? and ? order by abs(target-?)", (x - 0x10000, x + 0x10000, x)):
            print(f"{name(fn)}  r2{off:+#x} -> 0x{v:08X} ({v - x:+#x})")
    elif a.cmd == "big":
        for r in c.execute("select addr,file,nlines from funcs order by nlines desc limit ?", (int(a.arg or 20),)): print(f"{name(r[0])} {r[1]} {r[2]} lines")
    elif a.cmd == "note":
        c.execute("insert into notes values(?,?,?,?)", (h(a.arg), a.text, 1 if a.verified else 0, time.strftime("%Y-%m-%d %H:%M"))); c.commit(); print("saved")
    elif a.cmd == "notes":
        for ad, t, v, ts in c.execute("select * from notes where text like ? order by addr", (f"%{a.arg or ''}%",)):
            print(f"{name(ad)} [{'VERIFIED' if v else 'ASSUMED'}] {t} ({ts})")
    else: print(__doc__)

if __name__ == "__main__": main()
