# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 3 (2026-12-13), read-only. Can the guest unwinder ever take its eh_return path (install a landing pad)?
# eh_reach3 = eh_reach2 + R3 (a call to a proven no-return function does not fall through, --noret=FILE)
#           + R4 (induction on the FIRST install: a frame whose function can only be entered from landing-pad code
#                 or from such functions cannot be active before the first install; needs --r1 --r2).
#
# The eh_return path of _Unwind_RaiseException 0x007147E0 / _Unwind_Resume_or_Rethrow 0x00714C20 runs only in phase 2,
# which runs only after phase 1 reported "handler found". It installs (eh_return) every landing pad phase 2 meets:
# cleanups of intermediate frames and the handler frame's own landing pad. The one case without any install is a
# "terminate" frame (call site missing from its call-site table) met with no cleanup crossed before it.
#
# Model (stated, not proven from bytes):
#  A1 libgcc unwind-dw2: search starts at the frame that called the entry; a frame whose return address has no FDE
#     ends the search (_URC_END_OF_STACK -> no phase 2, the caller terminates).
#  A2 personality OPD 0x00837D70 -> 0x0070FCA0 is __gxx_personality_v0: no LSDA or site without landing pad -> continue;
#     cleanup-only site -> continue in phase 1, install in phase 2; site with an action -> handler; site missing ->
#     terminate (phase 2 calls __cxa_call_terminate at that frame, no install there).
#  A3 an unresolved indirect call/tail in frame-owning code may throw with any outcome; tail calls (b) leave no frame;
#     TOC veneers are transparent.
#  A4 (with --a4) the 4 handler-pointer calls are resolved by data (see RESOLVED and the pass-3 report).
# Outcome of a throw escaping a callee: "plain" (no cleanup crossed) or "cleanup" (at least one crossed).
# Usage: py -3.12 -I eh_reach3.py <base dir> <eh_scan_v2.json> [out.json] [--a4] [--r1] [--r2] [--r3 --noret=FILE] [--r4]
import contextlib, io, json, os, sys
ARGS = [x for x in sys.argv if not x.startswith("--")]
A4 = "--a4" in sys.argv
base = ARGS[1]
sys.path.insert(0, base + "/tools"); sys.path.insert(0, base + "/pass2/engine"); sys.path.insert(0, base + "/pass2/engine/og")
from fdis import Img
import cfg_p5
im = Img()
eh = json.load(open(ARGS[2], encoding="utf-8"))
rows = json.load(open(base + "/pass2/engine/og/BCES00301_c7ac8b/funcmap_result_SIDE.json", encoding="utf-8"))["rows"]
CODE = sorted((int(r["addr"], 16), int(r["end"], 16)) for r in rows if r.get("end") and r["state"] in ("green", "yellow"))
VEN = {}
for r in rows:
    if r.get("end") and "toc_veneer" in (r.get("name") or ""):
        a = int(r["addr"], 16); t = cfg_p5.veneer_target(im.u32, a, int(r["end"], 16))
        if t: VEN[a] = t
FDE = {int(f["pc"], 16): dict(end=int(f["end"], 16), pers=f["personality"], lsda=int(f["lsda"], 16) if f["lsda"] else None) for f in eh["fdes"]}
U = {0x007147E0: "_Unwind_RaiseException", 0x00714C20: "_Unwind_Resume_or_Rethrow"}
RESOLVED = {0x00717080: [0x007170D0], 0x007170C0: [0x00717050], 0x007101DC: [0x007170D0], 0x00710210: [0x00717050]} if A4 else {}

# all call-site records, through eh_scan.py's own parser
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "eh_scan.py"), encoding="utf-8").read()
ns = {"__name__": "eh_scan_lib"}
saved = sys.argv; sys.argv = ["eh_scan.py", eh["elf"]]
with contextlib.redirect_stdout(io.StringIO()):
    exec(compile(src, "eh_scan.py", "exec"), ns)
sys.argv = saved
SITES = {}
for f in ns["fdes"]:
    if f["lsda"]:
        L = ns["lsdas"][f["lsda"]]
        assert L["lpstart_enc"] == 0xFF
        SITES[f["pc"]] = L["sites"]


def site_kind(fpc, pc):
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


def resolve(t):
    for _ in range(4):
        if t not in VEN:
            break
        t = VEN[t]
    return t


def scan(a, e):
    calls, tails, icalls, itails = [], [], [], []
    for p in range(a, e, 4):
        for t in RESOLVED.get(p, []):
            calls.append((p, t))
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
        elif op == 19 and (w >> 1) & 0x3FF == 528 and p not in RESOLVED:
            (icalls if w & 1 else itails).append(p)
    return calls, tails, icalls, itails


R1 = "--r1" in sys.argv
R2 = "--r2" in sys.argv
R3 = "--r3" in sys.argv
R4 = "--r4" in sys.argv
NR = set()
for _x in sys.argv:
    if _x.startswith("--noret="):
        NR = {int(v, 16) for v in json.load(open(_x.split("=", 1)[1], encoding="utf-8"))["noret"]}
assert not R3 or NR, "--r3 needs --noret=FILE"
assert not R4 or (R1 and R2), "--r4 needs --r1 and --r2"
import bisect
_starts = [c[0] for c in CODE]


def containing(t):
    i = bisect.bisect_right(_starts, t) - 1
    return CODE[i][0] if i >= 0 and CODE[i][0] <= t < CODE[i][1] else None


OPD_T = set()
if R1:                                              # every (code, toc) pair in data whose toc is a TOC value in use
    TOCS = set()
    for va, end, off, fl in im.segs:
        if fl & 1: continue
        for q in range(va, end - 8, 4):
            c = im.u32(q); t2 = im.u32(q + 4)
            if 0x10000 <= c < 0x7E06C8 and c % 4 == 0 and 0x7F0000 <= t2 < 0x9A6D80:
                OPD_T.add((c, t2)); TOCS.add(t2)
    from collections import Counter
    TC = Counter(t2 for c, t2 in OPD_T)
    OPD_T = {c for c, t2 in OPD_T if TC[t2] >= 16}  # a real TOC value is shared by many descriptors
LP_ONLY = set()


def reach_from_entry(a, e):
    """words of [a,e) reachable from a without entering a landing pad (sound over-approximation)."""
    seen, work = set(), [a]
    while work:
        p = work.pop()
        if p in seen or not (a <= p < e):
            continue
        seen.add(p)
        w = im.u32(p); op = w >> 26
        if op == 18:
            d = w & 0x03FFFFFC
            if d & 0x02000000: d -= 0x04000000
            t = (p + d) & 0xFFFFFFFF
            if w & 1:
                if not (R3 and (t in NR or resolve(t) in NR)): work.append(p + 4)
            elif a <= t < e: work.append(t)
            continue
        if op == 16:
            d = w & 0xFFFC
            if d & 0x8000: d -= 0x10000
            t = (p + d) & 0xFFFFFFFF
            work.append(p + 4)
            if a <= t < e: work.append(t)
            continue
        if op == 19 and (w >> 1) & 0x3FF == 16:          # bclr
            if ((w >> 21) & 0x14) != 0x14: work.append(p + 4)
            continue
        if op == 19 and (w >> 1) & 0x3FF == 528:         # bcctr
            if w & 1: work.append(p + 4)
            else: return set(range(a, e, 4))            # unknown table: everything counts as reachable
            continue
        work.append(p + 4)
    return seen


BODY = {}
for a, e in CODE:
    BODY[a] = (a, e)
for a, f in FDE.items():
    BODY[a] = (a, f["end"])                         # frame-owning bodies follow the FDE range
INFO = {a: scan(*BODY[a]) for a in BODY}
if R2:
    for a in SITES:
        e = FDE[a]["end"]; ok = reach_from_entry(a, e)
        LP_ONLY |= {p for p in range(a, e, 4) if p not in ok}
        c, t_, ic, it_ = INFO[a]
        INFO[a] = ([x for x in c if x[0] in ok], [x for x in t_ if x[0] in ok], [x for x in ic if x in ok], [x for x in it_ if x in ok])
ACTIVE = set(BODY)
INACTIVE_FDE = []
if R4:
    _rng = sorted(BODY.values())
    _rs = [x[0] for x in _rng]

    def in_body(p):
        i = bisect.bisect_right(_rs, p) - 1
        return i >= 0 and _rng[i][0] <= p < _rng[i][1]

    def fn_of(t):
        return t if t in BODY else containing(t)
    roots = {fn_of(c) for c in OPD_T} - {None}
    for va, end, off, fl in im.segs:                 # direct branches from code outside every known body
        if not fl & 1: continue
        for q in range(va, end, 4):
            w = im.u32(q); op = w >> 26
            if op not in (16, 18) or w & 2 or in_body(q): continue
            d = (w & 0x03FFFFFC) if op == 18 else (w & 0xFFFC)
            if op == 18 and d & 0x02000000: d -= 0x04000000
            if op == 16 and d & 0x8000: d -= 0x10000
            c = fn_of((q + d) & 0xFFFFFFFF)
            if c is not None: roots.add(c)
    act, work = set(), [r for r in roots if r in BODY]
    while work:
        a = work.pop()
        if a in act: continue
        act.add(a)
        calls, tails, ic, it_ = INFO[a]
        for p, t in calls + tails:
            c = fn_of(t)
            if c is not None and c in BODY and c not in act: work.append(c)
    ACTIVE = act
    INACTIVE_FDE = sorted(a for a in FDE if a not in ACTIVE)
ALL = frozenset(("plain", "cleanup"))
out = {a: frozenset() for a in BODY}
for a in U:
    out[a] = frozenset(("plain",))


def outcome(t):
    if t in out:
        return out[t]
    c = containing(t)
    return out.get(c, frozenset()) if c is not None else frozenset()


def indirect():
    if not R1:
        return ALL
    r = set()
    for t in OPD_T:
        r |= outcome(t)
    return frozenset(r)


def step(a):
    if a in U:
        return out[a]
    if R4 and a not in ACTIVE:
        return frozenset()
    calls, tails, icalls, itails = INFO[a]
    r = set()
    for p, t in tails:
        r |= outcome(t)
    if itails:
        r |= indirect()
    if a in FDE:
        for p, t in calls + [(p, None) for p in icalls]:
            S = indirect() if t is None else outcome(t)
            if t == a or not S:
                continue
            k = site_kind(a, p)
            if k == "none":
                r |= S
            elif k == "cleanup":
                r.add("cleanup")
            # handler / terminate: the search stops in this frame (events below)
    return frozenset(r)


changed, it = True, 0
while changed:
    changed = False; it += 1
    for a in BODY:
        n = step(a)
        if n != out[a]:
            out[a] = n; changed = True
events = []
for a in FDE:
    if R4 and a not in ACTIVE:
        continue
    calls, tails, icalls, itails = INFO[a]
    for p, t in calls + [(p, None) for p in icalls]:
        S = indirect() if t is None else outcome(t)
        if t == a or not S:
            continue
        k = site_kind(a, p)
        if k == "handler":
            events.append(dict(kind="handler", eh_return=True, frame="0x%08X" % a, call="0x%08X" % p, callee="indirect" if t is None else "0x%08X" % t, outcomes=sorted(S)))
        elif k == "terminate":
            events.append(dict(kind="terminate", eh_return="cleanup" in S, frame="0x%08X" % a, call="0x%08X" % p, callee="indirect" if t is None else "0x%08X" % t, outcomes=sorted(S)))
res = dict(
    assumptions=["A1 libgcc unwind-dw2 search ends at a frame without FDE", "A2 personality 0x0070FCA0 = __gxx_personality_v0",
                 "A3 unresolved indirect calls/tails in frame-owning code may throw (any outcome); tail calls leave no frame; TOC veneers transparent"]
                + (["A4 handler-pointer calls resolved by data: " + ", ".join("0x%08X->%s" % (k, ["0x%08X" % x for x in v]) for k, v in RESOLVED.items())] if A4 else []),
    refinements=dict(R1_indirect_targets_are_opd_code=R1, opd_code_targets=len(OPD_T), R2_skip_landing_pad_only_sites=R2, landing_pad_only_words=len(LP_ONLY),
                     R3_noreturn_calls_end_flow=R3, noret_functions=len(NR), R4_first_install_induction=R4, active_bodies=len(ACTIVE),
                     inactive_fde_functions=["0x%08X" % a for a in INACTIVE_FDE]),
    iterations=it, fde_functions=len(FDE), lsda_functions=len(SITES), code_bodies=len(BODY),
    may_throw=sum(1 for v in out.values() if v), may_throw_after_cleanup=sum(1 for v in out.values() if "cleanup" in v),
    eh_return_reachable=any(e["eh_return"] for e in events),
    events_eh_return=[e for e in events if e["eh_return"]],
    events_terminate_direct=len([e for e in events if not e["eh_return"]]),
    unresolved_icall_frames=sorted("0x%08X" % a for a in FDE if INFO[a][2]),
    unresolved_itail_frames=sorted("0x%08X" % a for a in FDE if INFO[a][3]))
print(json.dumps(res, indent=1))
if len(ARGS) > 3:
    if os.path.exists(ARGS[3]):
        raise SystemExit("refusing to overwrite " + ARGS[3])
    json.dump(dict(res, events_all=events, may_throw_list=sorted("0x%08X" % a for a, v in out.items() if v)), open(ARGS[3], "w", encoding="utf-8"), indent=1)
