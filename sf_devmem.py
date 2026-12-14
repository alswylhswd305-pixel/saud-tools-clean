# Copyright (c) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Saud-Commercial
"""sf_devmem.py -- SAUD Developer Mode, memory layer: read OUR running game's guest memory from outside (read-only).

  python sf_devmem.py snap --pid P --out F.snap           snapshot all committed guest pages (zlib, sparse)
  python sf_devmem.py find F.snap --save APP.BIN          where the save image (or parts of it) lives in guest memory
  python sf_devmem.py diff A.snap B.snap --lo 0x.. --hi 0x.. [--max 200]   changed bytes between two snapshots

The engine reserves the whole 32-bit guest space as ONE VirtualAlloc block of VM_SIZE = 0x100010000 bytes
(boot_main.cpp), demand-committed. Guest address = host address - block base. No engine change is needed.
This module never writes to the game; writing (cheats) comes later, gated, after fields are verified.
"""
import argparse, ctypes, ctypes.wintypes as W, os, struct, sys, zlib

VM_SIZE = 0x100010000
class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p), ("AllocationProtect", W.DWORD),
                ("PartitionId", W.WORD), ("RegionSize", ctypes.c_size_t), ("State", W.DWORD), ("Protect", W.DWORD), ("Type", W.DWORD)]
k32 = ctypes.WinDLL("kernel32", use_last_error=True) if os.name == "nt" else None   # Windows only; importing elsewhere is safe
if k32 is not None:
    k32.OpenProcess.restype = W.HANDLE
    k32.VirtualQueryEx.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]; k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
MEM_COMMIT = 0x1000

def regions(h):
    a = 0; m = MBI()
    while k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
        yield m.BaseAddress or 0, m.AllocationBase or 0, m.RegionSize, m.State, m.Protect
        a = (m.BaseAddress or 0) + m.RegionSize
        if a >= 1 << 47: break

def find_vm(h):
    tot = {}
    for base, ab, size, st, pr in regions(h):
        if ab: tot[ab] = tot.get(ab, 0) + size
    c = [ab for ab, s in tot.items() if s == VM_SIZE]
    return c[0] if len(c) == 1 else None

def snap(pid, out):
    h = k32.OpenProcess(0x0400 | 0x0010, False, pid)
    if not h: sys.exit("OpenProcess failed %d" % ctypes.get_last_error())
    vb = find_vm(h)
    if vb is None: sys.exit("guest memory block not found")
    n = 0; tot = 0
    with open(out, "wb") as f:
        f.write(b"SFSNAP1\0" + struct.pack("<Q", vb))
        for base, ab, size, st, pr in regions(h):
            if ab != vb or st != MEM_COMMIT or pr in (0x01, 0x100): continue
            buf = ctypes.create_string_buffer(size); got = ctypes.c_size_t(0)
            if not k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(got)): continue
            data = buf.raw[:got.value]; z = zlib.compress(data, 1)
            f.write(struct.pack("<QQQ", base - vb, len(data), len(z))); f.write(z); n += 1; tot += len(data)
    k32.CloseHandle(h)
    print(f"snapshot {out}: vm_base 0x{vb:X}, {n} regions, {tot/2**20:.0f} MB guest memory")

def load(p):
    with open(p, "rb") as f:
        assert f.read(8) == b"SFSNAP1\0"; vb = struct.unpack("<Q", f.read(8))[0]; regs = []
        while True:
            hd = f.read(24)
            if len(hd) < 24: break
            ga, ln, zl = struct.unpack("<QQQ", hd); regs.append((ga, zlib.decompress(f.read(zl))))
    return vb, regs

def find(p, save, chunk=64, step=4096):
    vb, regs = load(p); img = open(save, "rb").read(); hits = {}
    for off in range(0, len(img) - chunk, step):
        c = img[off:off + chunk]
        if c.count(0) > chunk * 3 // 4: continue
        for ga, d in regs:
            i = d.find(c)
            while i >= 0:
                hits.setdefault(ga + i - off, []).append(off); i = d.find(c, i + 1)
    for base, offs in sorted(hits.items(), key=lambda kv: -len(kv[1]))[:10]:
        print(f"save image base guess 0x{base:08X}: {len(offs)} chunks match (offsets {offs[0]:#x}..{offs[-1]:#x})")
    return hits

def diff(a, b, lo, hi, mx):
    _, ra = load(a); _, rb = load(b); ma = {ga: d for ga, d in ra}; out = []
    for ga, d in rb:
        if ga + len(d) <= lo or ga >= hi or ga not in ma: continue
        e = ma[ga]; s = max(lo, ga) - ga; t = min(hi, ga + len(d)) - ga
        for i in range(s, min(t, len(e))):
            if d[i] != e[i]: out.append((ga + i, e[i], d[i]))
    print(f"{len(out)} bytes changed in 0x{lo:X}..0x{hi:X}")
    for ga, x, y in out[:mx]: print(f"  0x{ga:08X}  {x:02X} -> {y:02X}")
    return out

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("snap"); s.add_argument("--pid", type=int, required=True); s.add_argument("--out", required=True)
    s = sp.add_parser("find"); s.add_argument("snap"); s.add_argument("--save", required=True)
    s = sp.add_parser("diff"); s.add_argument("a"); s.add_argument("b"); s.add_argument("--lo", type=lambda x: int(x, 0), default=0)
    s.add_argument("--hi", type=lambda x: int(x, 0), default=1 << 32); s.add_argument("--max", type=int, default=200)
    a = ap.parse_args()
    if a.cmd == "snap": snap(a.pid, a.out)
    elif a.cmd == "find": find(a.snap, a.save)
    else: diff(a.a, a.b, a.lo, a.hi, a.max)
