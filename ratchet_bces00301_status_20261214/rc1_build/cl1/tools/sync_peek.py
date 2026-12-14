"""sync_peek -- who holds which LV2 mutex in a running SAUD port? Read-only, from OUTSIDE the process.

  python sync_peek.py PID --map EXE.map [--all] [--out FILE]

Reads the runtime's global tables g_sys_mutexes / g_sys_conds (ps3recomp runtime/syscalls/sys_mutex.h, sys_cond.h) with
ReadProcessMemory, using the link map for their addresses. For every mutex that is held or has waiters it prints:
  id, name, recursive, guest owner tid, guest lock_count, waiters, and the Win32 CRITICAL_SECTION fields
  (OwningThread = HOST thread id, RecursionCount, LockCount).
The HOST thread id is the same id saud.hoststack prints ("== thread 12345"), so a blocked sys_mutex_lock can be traced
to the thread that owns the lock. Conditions with waiters are listed with their mutex id.
A mismatch between the guest view (owner tid/lock_count) and the host view (OwningThread/RecursionCount) is flagged:
that is a runtime bookkeeping bug, not a guest deadlock.
Layout (x64, clang-cl): sys_mutex_info = 88 bytes, sys_cond_info = 80 bytes; checked at run time (every `active` must
be 0 or 1) so a changed struct is reported instead of silently misread.
Own code (Claude, 2026-12-07). Nothing is written into the game.
"""
import argparse, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guest_peek as gp

MUTEX_SIZE, MUTEX_MAX = 88, 8192
COND_SIZE, COND_MAX = 80, 8192


def parse_mutex(b):
    """dict from one 88-byte sys_mutex_info."""
    active, = struct.unpack_from("<i", b, 0)
    name = b[4:12].split(b"\0")[0].decode("latin1", "replace")
    protocol, recursive = struct.unpack_from("<Ii", b, 12)
    owner_tid, lock_count, waiters = struct.unpack_from("<Qii", b, 24)
    cs_lock, cs_rec, cs_owner = struct.unpack_from("<iiQ", b, 48)
    return dict(active=active, name=name, protocol=protocol, recursive=recursive, owner_tid=owner_tid,
                lock_count=lock_count, waiters=waiters, cs_lock=cs_lock, cs_rec=cs_rec, cs_owner=cs_owner)


def parse_cond(b):
    active, mutex_id = struct.unpack_from("<iI", b, 0)
    name = b[8:16].split(b"\0")[0].decode("latin1", "replace")
    initialized, = struct.unpack_from("<i", b, 16)
    waiters, = struct.unpack_from("<Q", b, 24)
    return dict(active=active, mutex_id=mutex_id, name=name, initialized=initialized, waiters=waiters)


def layout_ok(raw, size, count):
    return all(struct.unpack_from("<i", raw, i * size)[0] in (0, 1) for i in range(count))


def report(mraw, craw, show_all=False):
    L = []
    if not layout_ok(mraw, MUTEX_SIZE, MUTEX_MAX):
        L.append("!! g_sys_mutexes layout check FAILED (an `active` field is not 0/1): struct changed, output unreliable")
    held = []
    for i in range(MUTEX_MAX):
        m = parse_mutex(mraw[i * MUTEX_SIZE:(i + 1) * MUTEX_SIZE])
        if not m["active"]:
            continue
        busy = m["lock_count"] != 0 or m["waiters"] != 0 or m["cs_owner"] != 0 or m["cs_rec"] != 0
        if busy or show_all:
            flag = ""
            if (m["lock_count"] > 0) != (m["cs_owner"] != 0):
                flag = "  <== MISMATCH guest lock_count vs host owner"
            elif m["lock_count"] != m["cs_rec"]:
                flag = "  <== MISMATCH guest lock_count vs host RecursionCount"
            L.append("mutex %4d '%-8s' rec=%d guest_owner_tid=%d lock_count=%d waiters=%d | host CS OwningThread=%d "
                     "RecursionCount=%d LockCount=%d%s" % (i + 1, m["name"], m["recursive"], m["owner_tid"],
                                                          m["lock_count"], m["waiters"], m["cs_owner"], m["cs_rec"],
                                                          m["cs_lock"], flag))
            if busy:
                held.append(i + 1)
    n_act = sum(1 for i in range(MUTEX_MAX) if struct.unpack_from("<i", mraw, i * MUTEX_SIZE)[0] == 1)
    L.insert(0, "# %d active mutexes, %d held or waited on" % (n_act, len(held)))
    if craw is not None:
        if not layout_ok(craw, COND_SIZE, COND_MAX):
            L.append("!! g_sys_conds layout check FAILED")
        for i in range(COND_MAX):
            c = parse_cond(craw[i * COND_SIZE:(i + 1) * COND_SIZE])
            if c["active"] and (c["waiters"] or show_all):
                L.append("cond  %4d '%-8s' mutex=%d waiters=%s" % (i + 1, c["name"], c["mutex_id"],
                                                                 "yes" if c["waiters"] else "no"))
    return L


def read_tables(pid, map_path):
    g = gp.GuestPeek(pid, map_path)
    mraw = g.host_global(map_path, "g_sys_mutexes", MUTEX_SIZE * MUTEX_MAX)
    craw = g.host_global(map_path, "g_sys_conds", COND_SIZE * COND_MAX)
    g.close()
    if mraw is None:
        raise RuntimeError("g_sys_mutexes not found in map or not readable")
    return mraw, craw


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("pid", type=int); ap.add_argument("--map", required=True)
    ap.add_argument("--all", action="store_true", help="list every active mutex/cond, not only busy ones")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    mraw, craw = read_tables(a.pid, a.map)
    txt = "\n".join(["# sync_peek pid %d" % a.pid] + report(mraw, craw, a.all)) + "\n"
    if a.out:
        open(a.out, "a", encoding="utf-8").write(txt)
    else:
        sys.stdout.write(txt)


if __name__ == "__main__":
    main()
