"""Small test for sync_peek.py and smc_owner.py: no game needed. Run: python test_sync_peek.py -> "ALL OK", exit 0."""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sync_peek as sp
import smc_owner as so


def mutex(active, name, rec, owner, cnt, waiters, cs_lock, cs_rec, cs_owner):
    b = bytearray(sp.MUTEX_SIZE)
    struct.pack_into("<i", b, 0, active); b[4:4 + len(name)] = name
    struct.pack_into("<Ii", b, 12, 2, rec); struct.pack_into("<Qii", b, 24, owner, cnt, waiters)
    struct.pack_into("<iiQ", b, 48, cs_lock, cs_rec, cs_owner)
    return bytes(b)


raw = bytearray(sp.MUTEX_SIZE * sp.MUTEX_MAX)
raw[0:88] = mutex(1, b"idle", 0, 0, 0, 0, -1, 0, 0)                 # id 1: active, free
raw[88:176] = mutex(1, b"held", 1, 7, 2, 1, -2, 2, 4242)            # id 2: held twice by host thread 4242, 1 waiter
raw[176:264] = mutex(1, b"bad", 0, 0, 0, 1, -2, 1, 5151)            # id 3: guest says free, host says owned
craw = bytearray(sp.COND_SIZE * sp.COND_MAX)
struct.pack_into("<iI", craw, 0, 1, 2); craw[8:12] = b"cnd1"; struct.pack_into("<Q", craw, 24, 0x1234)
L = sp.report(bytes(raw), bytes(craw))
txt = "\n".join(L)
assert "# 3 active mutexes, 2 held or waited on" in txt, txt
assert "mutex    2 'held    ' rec=1 guest_owner_tid=7 lock_count=2 waiters=1 | host CS OwningThread=4242" in txt, txt
assert "MISMATCH" not in [l for l in L if "'held" in l][0]
assert "MISMATCH guest lock_count vs host owner" in [l for l in L if "'bad" in l][0]
assert "cond     1 'cnd1    ' mutex=2 waiters=yes" in txt, txt
assert "'idle" not in txt
print("OK sync_peek.report: held mutex, mismatch flag, cond waiter, idle mutex hidden")
bad = bytearray(raw); struct.pack_into("<i", bad, 5 * 88, 77)
assert "layout check FAILED" in "\n".join(sp.report(bytes(bad), None))
print("OK sync_peek layout check")

# smc_owner: one fake module at blob offset 0x40 holding a known word at LS 0x4100
blob = bytearray(0x400)
h = 0x40
struct.pack_into(">II", blob, h + 0x10, 0x80, 0x200); blob[h + 0x20:h + 0x24] = b"\xc0\xde\xc0\xde"
struct.pack_into(">I", blob, h + 0x28, 0x4000); struct.pack_into(">I", blob, h + 0x100, 0x12345678)
elf = bytearray(0x40 + 0x38) + blob
elf[0:6] = b"\x7fELF\x02\x02"; struct.pack_into(">Q", elf, 0x20, 0x40); struct.pack_into(">HH", elf, 0x36, 0x38, 1)
struct.pack_into(">IIQQQQ", elf, 0x40, 1, 0, 0x78, 0x10000, 0, len(blob))
mods = so.find_modules(bytes(elf))
assert len(mods) == 1 and mods[0][0] == 0x10040 and mods[0][1] == 0x80, mods
assert so.owners(mods, 0x4100, 0x12345678) == [0] and so.owners(mods, 0x4104, 0x12345678) == []
print("OK smc_owner: module found at EA 0x10040, word owner resolved")
print("ALL OK")
