# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 3 (2026-12-13), read-only: can the search phase of the guest unwinder ever report a handler?
# If not, the eh_return path of _Unwind_RaiseException (0x007147E0) / _Unwind_Resume_or_Rethrow (0x00714C20) is dead.
#
# Model (stated, not proven from bytes; see report):
#  A1  the unwinder is GCC libgcc unwind-dw2: the search starts at the frame that called the entry and walks up by FDE;
#      a frame whose return address has no FDE ends the search with _URC_END_OF_STACK (no handler, caller terminates).
#  A2  the personality (OPD 0x00837D70 -> 0x0070FCA0) is GCC __gxx_personality_v0: no LSDA -> continue; call site in the
#      table with no landing pad or a cleanup only -> continue; call site with an action (catch or exception spec) or a
#      call site missing from the table -> handler found (the second one means std::terminate through a landing pad).
#  A3  every indirect call (bctrl) or indirect tail (bctr that is not a recognised jump table) in a frame-owning function
#      may throw. Tail calls (b) leave no frame. TOC veneers are transparent.
# Event E = a call site whose callee may throw, in a frame whose personality would report a handler.
# Usage: py -3.12 -I eh_reach.py <base dir> <eh_scan_v2.json> [out.json]
import json, os, sys
base = sys.argv[1]
sys.path.insert(0, base + "/tools"); sys.path.insert(0, base + "/pass2/engine"); sys.path.insert(0, base + "/pass2/engine/og")
from fdis import Img
import cfg_p5
im = Img()
eh = json.load(open([x for x in sys.argv if not x.startswith("--")][2], encoding="utf-8"))
rows = json.load(open(base + "/pass2/engine/og/BCES00301_c7ac8b/funcmap_result_SIDE.json", encoding="utf-8"))["rows"]
CODE = [(int(r["addr"], 16), int(r["end"], 16)) for r in rows if r.get("end") and r["state"] in ("green", "yellow")]
CODE.sort()
VEN = {}
for r in rows:
    if r.get("end") and "toc_veneer" in (r.get("name") or ""):
        a = int(r["addr"], 16); t = cfg_p5.veneer_target(im.u32, a, int(r["end"], 16))
        if t: VEN[a] = t
FDE = {int(f["pc"], 16): dict(end=int(f["end"], 16), pers=f["personality"], lsda=int(f["lsda"], 16) if f["lsda"] else None) for f in eh["fdes"]}
U = {0x007147E0: "_Unwind_RaiseException", 0x00714C20: "_Unwind_Resume_or_Rethrow"}
EXTRA_EH = {0x00714E60: "_Unwind_Resume (landing pads only)", 0x007150A8: "_Unwind_ForcedUnwind?"}


def resolve(t):
    seen = 0
    while t in VEN and seen < 4:
        t = VEN[t]; seen += 1
    return t


def body_of(a):
    """the frame-owning body: FDE range if any, else the map row."""
    if a in FDE:
        return a, FDE[a]["end"]
    for s, e in CODE:
        if s == a:
            return s, e
    return None


# call-site tables (start/len/lp relative to the function start; LPStart omitted in every LSDA here -> checked below)
SITES = {}
for L in eh["handler_sites_all"]:
    pass
import subprocess
# re-read every LSDA through eh_scan's parser to get ALL call sites (not only handler ones)
sys.argv_saved = sys.argv
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "eh_scan.py"), encoding="utf-8").read()
ns = {"__name__": "eh_scan_lib"}
sys.argv = ["eh_scan.py", eh["elf"]]
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    exec(compile(src, "eh_scan.py", "exec"), ns)
sys.argv = sys.argv_saved
for f in ns["fdes"]:
    if f["lsda"]:
        L = ns["lsdas"][f["lsda"]]
        assert L["lpstart_enc"] == 0xFF, "LPStart present"
        SITES[f["pc"]] = L["sites"]


def classify_site(fpc, pc):
    """what the personality of frame fpc does for an exception passing call site pc: 'none' / 'cleanup' / 'handler' / 'terminate'."""
    f = FDE[fpc]
    if not f["pers"] or f["lsda"] is None:
        return "none"
    off = pc - fpc
    for s in SITES[fpc]:
        if s["start"] <= off < s["start"] + s["len"]:
            if not s["lp"]:
                return "none"
            return "handler" if s["action"] else "cleanup"
    return "terminate"


# A4 (measured in pass 3, see PASS3 report): indirect calls whose target set is fixed by data.
#   G1 = 0x0093CC00 (terminate handler), G2 = 0x0093CC04 (unexpected handler); the only 4 words holding their addresses are
#   TOC 0x0085DA08 slots; the only stores are in set_terminate 0x007170E8 / set_unexpected 0x00717160, which have no
#   b/bl caller and whose OPD descriptors 0x008380D8 / 0x008380E0 are not referenced by any data word.
#   Initial G1 = OPD 0x008380D0 -> 0x007170D0 (bl abort 0x00705B60); initial G2 = OPD 0x008380C0 -> 0x00717050.
#   Exception headers get their handler fields from G1/G2 in __cxa_throw (0x007102D8 loads TOC slots 0x857EA4/0x857EA0).
RESOLVED = {0x00717080: [0x007170D0],            # terminate(): call *G1
            0x007170C0: [0x00717050],            # unexpected(): call *G2
            0x007101DC: [0x007170D0],            # __terminate(h), h = header.terminateHandler = G1
            0x00710210: [0x00717050]}            # __unexpected(h), h = header.unexpectedHandler = G2
USE_RESOLVED = "--a4" in sys.argv


def scan(a, e):
    calls, tails, icalls, itails = [], [], [], []
    if USE_RESOLVED:
        for p in range(a, e, 4):
            for t in RESOLVED.get(p, []):
                calls.append((p, t))
    for p in range(a, e, 4):
        w = im.u32(p); op = w >> 26
        if op == 18 and not w & 2:
            d = w & 0x03FFFFFC
            if d & 0x02000000: d -= 0x04000000
            t = (p + d) & 0xFFFFFFFF
            if w & 1: calls.append((p, resolve(t)))
            elif not (a <= t < e): tails.append((p, resolve(t)))
        elif op == 16 and not w & 2:
            d = w & 0xFFFC
            if d & 0x8000: d -= 0x10000
            t = (p + d) & 0xFFFFFFFF
            if w & 1: calls.append((p, resolve(t)))
            elif not (a <= t < e): tails.append((p, resolve(t)))
        elif op == 19 and (w >> 1) & 0x3FF == 528:           # bcctr[l]
            if USE_RESOLVED and p in RESOLVED:
                continue
            (icalls if w & 1 else itails).append(p)
    return calls, tails, icalls, itails


# jump tables: a bctr directly preceded (within 8 words) by mtctr after an add of a table load is treated by C5; here we only
# need the FDE-owning bodies: list their bctr so a human can see each one.
INFO = {}
for fpc in FDE:
    INFO[fpc] = scan(fpc, FDE[fpc]["end"])
# may_throw(G): a call to G can make the search examine the caller's frame (G in U, or G throws out of its own frames)
memo = {}
events = []


def may_throw(g, stack=()):
    if g in U:
        return True
    if g in memo:
        return memo[g]
    if g in stack:
        return False                                  # least fixpoint: a cycle alone does not throw
    b = body_of(g)
    if b is None:
        memo[g] = False; return False
    a, e = b
    calls, tails, icalls, itails = INFO.get(a) or scan(a, e)
    st = stack + (g,)
    r = False
    for p, t in tails:                                # no frame of g: its caller's frame is next
        if may_throw(t, st): r = True
    if itails:
        r = True                                      # A3
    if a in FDE:                                      # g's frame is searched at each throwing call site
        for p, t in calls:
            if t != g and may_throw(t, st):
                k = classify_site(a, p)
                if k in ("handler", "terminate"):
                    events.append(dict(frame="0x%08X" % a, call="0x%08X" % p, callee="0x%08X" % t, personality_result=k))
                else:
                    r = True
        for p in icalls:
            k = classify_site(a, p)
            if k in ("handler", "terminate"):
                events.append(dict(frame="0x%08X" % a, call="0x%08X" % p, callee="indirect", personality_result=k))
            else:
                r = True
    # a non-FDE frame that calls something throwing ends the search there (A1): it does not throw out
    memo[g] = r
    return r


# evaluate from every function that owns a frame or is a code row (covers all callers)
for a, e in CODE:
    may_throw(a)
for fpc in FDE:
    may_throw(fpc)
# memo can be order-dependent with the cycle cut; iterate to a fixpoint
for _ in range(20):
    old = dict(memo); memo.clear(); events.clear()
    for a, e in CODE:
        may_throw(a)
    if memo == old:
        break
ev = {(x["frame"], x["call"], x["callee"], x["personality_result"]) for x in events}
out = dict(
    assumptions=["A1 libgcc unwind-dw2 search, ends at a frame without FDE", "A2 personality 0x0070FCA0 = __gxx_personality_v0",
                 "A3 indirect calls/tails in frame-owning code may throw; tail calls leave no frame; TOC veneers transparent"],
    unwinder_entries={"0x%08X" % k: v for k, v in U.items()},
    fde_functions=len(FDE), lsda_functions=len(SITES),
    may_throw_functions=sorted("0x%08X" % k for k, v in memo.items() if v),
    fde_functions_with_icall=["0x%08X" % k for k, v in INFO.items() if v[2]],
    fde_functions_with_itail=["0x%08X" % k for k, v in INFO.items() if v[3]],
    events=[dict(frame=f, call=c, callee=t, personality_result=k) for f, c, t, k in sorted(ev)])
print(json.dumps(dict((k, v) if not isinstance(v, list) or len(v) < 60 else (k, v[:60] + ["... %d total" % len(v)]) for k, v in out.items()), indent=1))
out["a4_resolved_icalls"] = {"0x%08X" % k: ["0x%08X" % x for x in v] for k, v in RESOLVED.items()} if USE_RESOLVED else None
ARGS = [x for x in sys.argv if not x.startswith("--")]
if len(ARGS) > 3:
    if os.path.exists(ARGS[3]):
        raise SystemExit("refusing to overwrite " + ARGS[3])
    json.dump(out, open(ARGS[3], "w", encoding="utf-8"), indent=1)
