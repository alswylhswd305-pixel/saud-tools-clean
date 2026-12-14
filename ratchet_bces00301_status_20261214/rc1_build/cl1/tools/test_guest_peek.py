"""Small test for guest_peek.py: no game needed.
1. read_mem reads known bytes from a child python process (address printed by the child).
2. map_symbol_rva parses a two-line fake link map.
Run: python test_guest_peek.py   -> prints OK lines, exit code 0 on success.
"""
import os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guest_peek as gp

child_src = ("import ctypes,sys,time\n"
             "b=ctypes.create_string_buffer(bytes(range(64)),64)\n"
             "print(ctypes.addressof(b),flush=True)\n"
             "time.sleep(20)\n")
p = subprocess.Popen([sys.executable, "-c", child_src], stdout=subprocess.PIPE, text=True)
try:
    addr = int(p.stdout.readline().strip())
    h = gp.k32.OpenProcess(gp.PROCESS_QUERY_VM_READ, False, p.pid)
    assert h, "OpenProcess failed"
    got = gp.read_mem(h, addr, 64)
    assert got == bytes(range(64)), "read_mem returned wrong bytes: %r" % (got,)
    print("OK read_mem: 64 known bytes read from child pid", p.pid)
    assert gp.read_mem(h, 8, 16) is None
    print("OK read_mem: unreadable address returns None")
    gp.k32.CloseHandle(h)
finally:
    p.kill()
    p.wait()
    p.stdout.close()

d = tempfile.mkdtemp(prefix="guest_peek_test_")
mp = os.path.join(d, "fake.map")
open(mp, "w").write(" Preferred load address is 0000000140000000\n"
                    " 0003:02fa7620       vm_base                    000000014af6b620     main.cpp.obj\n"
                    " 0003:00000010       other                      0000000140001010     x.obj\n")
assert gp.map_symbol_rva(mp, "vm_base") == 0xAF6B620
assert gp.map_symbol_rva(mp, "missing") is None
print("OK map_symbol_rva: vm_base rva 0xAF6B620, missing -> None")
print("ALL OK (temp map left in", d, "- nothing deleted)")
