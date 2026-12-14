
# make_rc_src.py -- release_candidate side sources (own code, 2026-12-13). Reads hits_src copies, never writes them.
import os, re, hashlib, json
SRC = r"<HOME>\Documents\Codex\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\cl1\hits_src"
RC  = r"<HOME>\SAUD_Strategic_Trial\release_candidate"
OUT = os.path.join(RC, "src")
os.makedirs(OUT, exist_ok=True)
# bit -> (file, function address, label)
STUBS = [
  (1, "ppu_recomp_000.cpp", "001B5100", "platform_set_water implementation (called by Lua binder 0x1DC370)"),
  (2, "ppu_recomp_000.cpp", "001C4188", "hero_force_underwater_fx implementation (called by Lua binder 0x1EB6A0)"),
  (4, "ppu_recomp_002.cpp", "004B0AA0", "WaterUpdate marker/wait routine (called by 0x371EE0)"),
  (8, "ppu_recomp_002.cpp", "004EE1D8", "igCaustics marker/wait routine (called by 0x371EE0)"),
]
HELPER = '''
/* [saud-rc-water] release_candidate side copy (2026-12-13). SAUD_NO_WATER=<bits> skips water functions at entry:
   1=0x1B5100 platform_set_water, 2=0x1C4188 hero_force_underwater_fx, 4=0x4B0AA0 WaterUpdate, 8=0x4EE1D8 igCaustics.
   Unset or 0 = identical behaviour to the original lifted code. */
#include <cstdlib>
static inline int saud_rc_water_off(int bit) {
    static int v = -1;
    if (v < 0) { const char* e = std::getenv("SAUD_NO_WATER"); int x = e ? (int)std::strtol(e, nullptr, 0) : 0; v = x < 0 ? 0 : x; }
    return (v & bit) != 0;
}
'''
report = {"stubs": []}
for fname in ("ppu_recomp_000.cpp", "ppu_recomp_002.cpp"):
    src = os.path.join(SRC, fname)
    data = open(src, "rb").read()
    report.setdefault("sources", {})[fname] = {"src": src, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    text = data.decode("utf-8", errors="surrogateescape")
    # put helper after the last #include line of the file header (first 400 lines)
    NL = "\r\n" if "\r\n" in text[:5000] else "\n"
    lines = text.split("\n")
    last_inc = max(i for i, l in enumerate(lines[:400]) if l.lstrip().startswith("#include"))
    lines.insert(last_inc + 1, HELPER.replace("\n", NL))
    text = "\n".join(lines)
    for bit, f, addr, label in STUBS:
        if f != fname: continue
        head = "void func_%s(ppu_context* ctx) {" % addr + NL
        n = text.count(head)
        assert n == 1, (addr, n)
        i = text.index(head) + len(head)
        hit = "    SAUD_HIT(0x%s);  /* [saud-hits] */" % addr + NL
        assert text[i:i+len(hit)] == hit, (addr, text[i:i+80])
        i += len(hit)
        stub = "    if (saud_rc_water_off(%d)) return;  /* [saud-rc-water] %s: plain blr, frame untouched */" % (bit, label) + NL
        text = text[:i] + stub + text[i:]
        report["stubs"].append({"bit": bit, "addr": "0x" + addr, "file": fname, "what": label})
    out = os.path.join(OUT, fname)
    open(out, "wb").write(text.encode("utf-8", errors="surrogateescape"))
    report["sources"][fname]["rc_copy"] = out
json.dump(report, open(os.path.join(RC, "rc_src_report.json"), "w"), indent=1)
print(json.dumps(report, indent=1))

