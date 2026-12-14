"""guest_peek -- read GUEST (PS3) memory of a running SAUD port from OUTSIDE the process. Read-only.

  python guest_peek.py PID --map EXE.map 0xD48D00:128 0x8437E0:4 ...
  python guest_peek.py PID --map EXE.map --deref 0x8437E0 --len 160      (read the u32 pointer stored there, dump its target)

How: the link map gives the RVA of the global `vm_base` (host pointer to guest address 0). ReadProcessMemory reads that
pointer, then guest bytes at vm_base+EA. Nothing is written into the game; no thread is suspended. Values are big-endian.
Library use: g = GuestPeek(pid, map_path); g.read(ea, n); g.u32(ea); g.hexdump(ea, n).
Written 2026-12-07 by Claude for the BCES00301 freeze work. Own code, no third-party code.
"""
import argparse, ctypes, ctypes.wintypes as W, re, struct, sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
k32.OpenProcess.restype = W.HANDLE
k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
k32.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]
psapi.EnumProcessModulesEx.argtypes = [W.HANDLE, ctypes.c_void_p, W.DWORD, ctypes.POINTER(W.DWORD), W.DWORD]
PROCESS_QUERY_VM_READ = 0x0400 | 0x0010


def read_mem(hproc, addr, n):
    """n bytes at host address addr, or None when the page is not readable."""
    buf = ctypes.create_string_buffer(n); got = ctypes.c_size_t()
    if not k32.ReadProcessMemory(hproc, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)) or got.value != n:
        return None
    return buf.raw


def map_symbol_rva(map_path, name):
    """RVA of an exact symbol name in an lld/link /MAP file, or None."""
    base = 0x140000000
    rx = re.compile(r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{8,16})\b")
    for ln in open(map_path, encoding="latin1", errors="replace"):
        m = re.search(r"Preferred load address is ([0-9a-fA-F]+)", ln)
        if m:
            base = int(m.group(1), 16); continue
        m = rx.match(ln)
        if m and m.group(1) == name:
            return int(m.group(2), 16) - base
    return None


class GuestPeek:
    def __init__(self, pid, map_path):
        self.h = k32.OpenProcess(PROCESS_QUERY_VM_READ, False, pid)
        if not self.h:
            raise OSError("OpenProcess failed (%d)" % ctypes.get_last_error())
        mods = (ctypes.c_void_p * 1024)(); need = W.DWORD()
        psapi.EnumProcessModulesEx(self.h, mods, ctypes.sizeof(mods), ctypes.byref(need), 3)
        self.exe_base = mods[0] or 0
        rva = map_symbol_rva(map_path, "vm_base")
        if rva is None or not self.exe_base:
            raise RuntimeError("vm_base not found in map or module list empty")
        raw = read_mem(self.h, self.exe_base + rva, 8)
        if raw is None:
            raise RuntimeError("cannot read vm_base")
        self.vm_base = struct.unpack("<Q", raw)[0]

    def host_global(self, map_path, name, n):
        rva = map_symbol_rva(map_path, name)
        return None if rva is None else read_mem(self.h, self.exe_base + rva, n)

    def read(self, ea, n):
        return read_mem(self.h, self.vm_base + (ea & 0xFFFFFFFF), n)

    def u32(self, ea):
        b = self.read(ea, 4)
        return None if b is None else struct.unpack(">I", b)[0]

    def u16(self, ea):
        b = self.read(ea, 2)
        return None if b is None else struct.unpack(">H", b)[0]

    def hexdump(self, ea, n):
        b = self.read(ea, n)
        if b is None:
            return ["  0x%08X: <unreadable>" % ea]
        out = []
        for o in range(0, n, 16):
            row = b[o:o + 16]
            words = " ".join(row[i:i + 4].hex().upper() for i in range(0, len(row), 4))
            out.append("  0x%08X: %s" % (ea + o, words))
        return out

    def close(self):
        if self.h:
            k32.CloseHandle(self.h); self.h = None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("pid", type=int); ap.add_argument("--map", required=True)
    ap.add_argument("ranges", nargs="*", help="EA[:LEN] in hex, LEN decimal (default 64)")
    ap.add_argument("--deref", action="append", default=[], help="EA holding a u32 guest pointer to dump")
    ap.add_argument("--len", type=int, default=64)
    a = ap.parse_args(argv)
    g = GuestPeek(a.pid, a.map)
    print("# vm_base host=0x%X exe_base=0x%X" % (g.vm_base, g.exe_base))
    for r in a.ranges:
        ea, _, ln = r.partition(":")
        print("\n".join(g.hexdump(int(ea, 16), int(ln) if ln else 64)))
    for d in a.deref:
        p = g.u32(int(d, 16))
        print("# *0x%08X = %s" % (int(d, 16), "<unreadable>" if p is None else "0x%08X" % p))
        if p:
            print("\n".join(g.hexdump(p, a.len)))
    g.close()


if __name__ == "__main__":
    main()
