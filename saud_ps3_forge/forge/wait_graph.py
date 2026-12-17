# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""python -m forge wait-graph: static PPU/SPU wait graph from an ELF + funcmap (read-only, no emulator).

What it finds (from ELF bytes only):
  PPU  calls (bl) to functions whose PROVEN funcmap name (green rows only; no auto-green) is a sync API, e.g.
       sys_event_flag_wait / _set, sys_event_queue_receive / sys_event_port_send, sys_cond_wait / _signal(_all),
       sys_mutex_lock / _unlock, sys_lwmutex_lock / _unlock, sys_lwcond_wait / _signal(_all), sys_semaphore_wait / _post,
       cellSpursEventFlagWait / Set, cellSpursSemaphoreP / V, sys_spu_thread_write_spu_mb, sys_spu_thread_write_snr;
       and direct "li r11,N ; sc" system calls with the same meaning (LV2 numbers from ps3recomp's lv2_syscall_table.h, MIT).
  SPU  rdch / rchcnt (wait / poll) and wrch (signal) on channels, in every SPU ELF embedded in the PPU ELF and in any
       extra SPU image given with --spu. SPU_RdInMbox (ch 29) is fed by sys_spu_thread_write_spu_mb; SPU_RdSigNotify1/2
       (ch 3/4) by sys_spu_thread_write_snr.
The sync object is the first argument (r3) when it is a constant or a TOC slot (found by a short backward scan inside the
same function); otherwise the object is the kind itself ("sys_mutex:?"), which matches any signaller of that kind.

Graph: function --waits--> object --signalled by--> function. Reports:
  * wait cycles: strongly connected components (>= 2 functions) of "F waits on an object that G signals";
  * unmatched waits: a wait whose object has no static signaller anywhere in the image (possible deadlock / missing
    producer). This is static evidence only: indirect calls and runtime-created objects are not seen.
"""
import bisect, json, os, struct

from . import outputs

# kind -> (wait names, signal names)    names are compared after stripping leading "_" and "stub_"/"import_" prefixes
KINDS = {
    "sys_event_flag": (("sys_event_flag_wait",), ("sys_event_flag_set",)),
    "sys_event_queue": (("sys_event_queue_receive",), ("sys_event_port_send",)),
    "sys_cond": (("sys_cond_wait",), ("sys_cond_signal", "sys_cond_signal_all", "sys_cond_signal_to")),
    "sys_mutex": (("sys_mutex_lock",), ("sys_mutex_unlock",)),
    "sys_lwmutex": (("sys_lwmutex_lock",), ("sys_lwmutex_unlock",)),
    "sys_lwcond": (("sys_lwcond_wait",), ("sys_lwcond_signal", "sys_lwcond_signal_all", "sys_lwcond_signal_to")),
    "sys_semaphore": (("sys_semaphore_wait",), ("sys_semaphore_post",)),
    "spurs_event_flag": (("cellSpursEventFlagWait",), ("cellSpursEventFlagSet",)),
    "spurs_semaphore": (("cellSpursSemaphoreP",), ("cellSpursSemaphoreV",)),
    "spu_in_mbox": ((), ("sys_spu_thread_write_spu_mb",)),
    "spu_snr": ((), ("sys_spu_thread_write_snr",)),
}
# LV2 syscall numbers (subset) from ps3recomp runtime/syscalls/lv2_syscall_table.h (MIT, sp00nznet/ps3recomp)
SYSCALLS = {85: "sys_event_flag_wait", 87: "sys_event_flag_set", 92: "sys_semaphore_wait", 94: "sys_semaphore_post",
            97: "sys_lwmutex_lock", 98: "sys_lwmutex_unlock", 102: "sys_mutex_lock", 104: "sys_mutex_unlock",
            107: "sys_cond_wait", 108: "sys_cond_signal", 109: "sys_cond_signal_all", 110: "sys_cond_signal_to",
            113: "sys_lwcond_wait", 115: "sys_lwcond_signal", 116: "sys_lwcond_signal_all", 130: "sys_event_queue_receive",
            138: "sys_event_port_send", 184: "sys_spu_thread_write_snr", 190: "sys_spu_thread_write_spu_mb"}
SPU_CH = {0: "SPU_RdEventStat", 3: "SPU_RdSigNotify1", 4: "SPU_RdSigNotify2", 28: "SPU_WrOutMbox", 29: "SPU_RdInMbox",
          30: "SPU_WrOutIntrMbox"}
SPU_CH_KIND = {29: "spu_in_mbox", 3: "spu_snr", 4: "spu_snr"}   # SPU waits fed by a PPU signaller
API = {}
for _k, (_w, _s) in KINDS.items():
    for _n in _w:
        API[_n] = (_k, "wait")
    for _n in _s:
        API[_n] = (_k, "signal")


def norm_name(n):
    n = (n or "").strip()
    for p in ("stub_", "import_", "imp_"):
        if n.startswith(p):
            n = n[len(p):]
    return n.lstrip("_")


def _s16(v):
    return v - 0x10000 if v & 0x8000 else v


class Funcs:
    def __init__(self, rows):
        self.rows = sorted(((outputs.hx(r["addr"]), outputs.hx(r["end"]), r) for r in rows), key=lambda x: x[0])
        self.starts = [r[0] for r in self.rows]
        self.by = {r[0]: r[2] for r in self.rows}

    def containing(self, a):
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and self.rows[i][0] <= a < self.rows[i][1]:
            return self.rows[i]
        return None

    def proven_name(self, a):
        r = self.by.get(a)
        return r.get("name") if r and r.get("state") == "green" else None


def r3_object(read32, call_pc, lo, depth=0, reg=3):
    """Backward scan (<= 24 words, same function, stops at branches) for the value of reg before call_pc."""
    p = call_pc - 4
    n = 0
    while p >= lo and n < 24:
        w = read32(p)
        if w is None:
            return None
        op = w >> 26
        if op in (16, 18) or w in (0x4E800020, 0x4E800420, 0x4E800421, 0x44000002):
            return None
        rt, ra, imm = (w >> 21) & 31, (w >> 16) & 31, w & 0xFFFF
        if op in (14, 15) and rt == reg:                 # addi / addis
            sh = imm << 16 if op == 15 else _s16(imm)
            if ra == 0:
                return ("const", (sh if op == 15 else sh) & 0xFFFFFFFF)
            if depth < 4:
                b = r3_object(read32, p, lo, depth + 1, ra)
                if b and b[0] == "const":
                    return ("const", (b[1] + sh) & 0xFFFFFFFF)
            return None
        if op == 24 and ra == reg:                       # ori ra,rs,ui
            if depth < 4:
                b = r3_object(read32, p, lo, depth + 1, rt)
                if b and b[0] == "const":
                    return ("const", b[1] | imm)
            return None
        if op in (32, 58) and rt == reg:                  # lwz / ld rT,d(rA)
            if ra == 2:
                return ("toc", _s16(imm & (0xFFFC if op == 58 else 0xFFFF)))
            return None
        if op == 31 and ((w >> 1) & 0x3FF) == 444 and ra == reg:   # or ra,rs,rb (mr)
            rs, rb = rt, (w >> 11) & 31
            if rs == rb and depth < 4:
                return r3_object(read32, p, lo, depth + 1, rs)
            return None
        if op == 31 and ra == reg and ((w >> 1) & 0x3FF) in (444, 412, 316, 28, 60, 124, 476, 24, 536, 792, 824, 26, 954, 922, 986):
            return None                                   # logical ops writing RA
        if rt == reg and op not in (36, 37, 38, 39, 44, 45, 47, 62, 31):  # any other write to reg
            return None
        if op == 31 and rt == reg and ((w >> 1) & 0x3FF) not in (151, 215, 407, 150, 183, 149, 181, 662, 918, 663, 727):
            return None
        p -= 4
        n += 1
    return None


def obj_id(kind, o, toc):
    if o is None:
        return kind + ":?"
    if o[0] == "const":
        return "%s@0x%08X" % (kind, o[1])
    return "%s@toc%+#x" % (kind, o[1]) if toc is None else "%s@[0x%08X]" % (kind, (toc + o[1]) & 0xFFFFFFFF)


# ---------------------------------------------------------------- SPU images
def spu_images(blob, base_name="ppu_elf"):
    """Every embedded big-endian ELF32 with e_machine 23 (SPU) inside blob -> [(name, [(vaddr, bytes)])]."""
    out, i = [], 0
    while True:
        i = blob.find(b"\x7fELF\x01\x02", i)
        if i < 0:
            return out
        hdr = blob[i:i + 52]
        if len(hdr) == 52 and struct.unpack(">H", hdr[18:20])[0] == 23:
            phoff, phentsize, phnum = struct.unpack(">I", hdr[28:32])[0], struct.unpack(">H", hdr[42:44])[0], struct.unpack(">H", hdr[44:46])[0]
            segs = []
            for k in range(min(phnum, 32)):
                o = i + phoff + k * phentsize
                if o + 32 > len(blob):
                    break
                t, off, va, pa, fs, ms, fl, al = struct.unpack(">IIIIIIII", blob[o:o + 32])
                if t == 1 and fs and (fl & 1) and i + off + fs <= len(blob):
                    segs.append((va, blob[i + off:i + off + fs]))
            if segs:
                out.append(("%s+0x%X" % (base_name, i), segs))
        i += 4


def load_spu_file(path):
    with open(path, "rb") as f:
        b = f.read()
    imgs = spu_images(b, os.path.basename(path))
    return imgs if imgs else [(os.path.basename(path), [(0, b)])]


def spu_events(name, segs):
    ev = []
    for va, data in segs:
        for k in range(0, len(data) - 3, 4):
            w = struct.unpack(">I", data[k:k + 4])[0]
            op11 = w >> 21
            ch = (w >> 7) & 0x7F
            if op11 == 0x00D:
                role = "wait"
            elif op11 == 0x00F:
                role = "poll"
            elif op11 == 0x10D:
                role = "signal"
            else:
                continue
            kind = SPU_CH_KIND.get(ch, "spu_ch%d" % ch)
            ev.append({"actor": "spu:" + name, "pc": "0x%05X" % (va + k), "api": ("rdch", "rchcnt", "wrch")[("wait", "poll", "signal").index(role)],
                       "channel": ch, "channel_name": SPU_CH.get(ch, "ch%d" % ch), "kind": kind,
                       "object": kind + ":?", "role": "wait" if role in ("wait", "poll") else "signal"})
    return ev


# ---------------------------------------------------------------- PPU
def ppu_events(elf, funcs, toc=None):
    ev = []
    for va, ve, off, fl in elf.segs:
        if not fl & 1:
            continue
        for p in range(va, ve - 3, 4):
            w = elf.u32(p)
            name = None
            if (w >> 26) == 18 and (w & 3) == 1:          # bl
                d = w & 0x03FFFFFC
                if d & 0x02000000:
                    d -= 0x04000000
                tgt = (p + d) & 0xFFFFFFFF
                name = norm_name(funcs.proven_name(tgt))
                via = "bl 0x%08X" % tgt
            elif w == 0x44000002:                          # sc
                q = p - 4
                f = funcs.containing(p)
                lo = f[0] if f else va
                while q >= lo and q > p - 64:
                    x = elf.u32(q)
                    if x is not None and (x & 0xFFFF0000) == 0x39600000:      # li r11,N
                        name = SYSCALLS.get(x & 0xFFFF)
                        via = "sc %d" % (x & 0xFFFF)
                        break
                    if x is not None and (x >> 21) & 31 == 11 and (x >> 26) in (14, 15, 24, 32, 58):
                        break
                    q -= 4
            if not name or name not in API:
                continue
            kind, role = API[name]
            f = funcs.containing(p)
            actor = ("ppu:0x%08X" % f[0]) if f else "ppu:unmapped@0x%08X" % p
            lo = f[0] if f else max(va, p - 96)
            o = r3_object(elf.u32, p, lo)
            ev.append({"actor": actor, "actor_name": (f[2].get("name") if f else None) or None, "pc": "0x%08X" % p, "api": name,
                       "via": via, "kind": kind, "object": obj_id(kind, o, toc), "role": role})
    return ev


# ---------------------------------------------------------------- graph
def build(events):
    waits, sigs = {}, {}
    for e in events:
        (waits if e["role"] == "wait" else sigs).setdefault(e["object"], set()).add(e["actor"])
    by_kind_sig = {}
    for o, a in sigs.items():
        by_kind_sig.setdefault(o.split(":")[0].split("@")[0], set()).update(a)

    def signallers(o):
        k = o.split(":")[0].split("@")[0]
        exact = set(sigs.get(o, ()))
        if o.endswith(":?"):
            return set(by_kind_sig.get(k, ())), False      # unknown object: any signaller of the kind may match
        return exact | set(sigs.get(k + ":?", ())), bool(exact)

    edges, unmatched = {}, []
    for o, ws in sorted(waits.items()):
        s, exact = signallers(o)
        if not s:
            for e in events:
                if e["role"] == "wait" and e["object"] == o:
                    unmatched.append({"object": o, "waiter": e["actor"], "pc": e["pc"], "api": e["api"],
                                      "reason": "no static signaller of %s in the image" % o})
        for w in ws:
            for g in s:
                if g != w:
                    edges.setdefault(w, {}).setdefault(g, set()).add(o)
    return waits, sigs, edges, unmatched


def sccs(edges):
    idx, low, on, st, out, c = {}, {}, set(), [], [], [0]
    nodes = sorted(set(edges) | {g for v in edges.values() for g in v})

    def visit(v):                                    # iterative Tarjan
        work = [(v, iter(sorted(edges.get(v, {}))))]
        idx[v] = low[v] = c[0]; c[0] += 1; st.append(v); on.add(v)
        while work:
            u, it = work[-1]
            nxt = next(it, None)
            if nxt is not None:
                if nxt not in idx:
                    idx[nxt] = low[nxt] = c[0]; c[0] += 1; st.append(nxt); on.add(nxt)
                    work.append((nxt, iter(sorted(edges.get(nxt, {})))))
                elif nxt in on:
                    low[u] = min(low[u], idx[nxt])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[u])
            if low[u] == idx[u]:
                comp = []
                while True:
                    x = st.pop(); on.discard(x); comp.append(x)
                    if x == u:
                        break
                if len(comp) >= 2:
                    out.append(sorted(comp))
    for v in nodes:
        if v not in idx:
            visit(v)
    return sorted(out)


def analyse(elf, funcmap_rows, spu_files=(), toc=None):
    funcs = Funcs(funcmap_rows)
    ev = ppu_events(elf, funcs, toc)
    for name, segs in spu_images(elf.b):
        ev += spu_events(name, segs)
    for p in spu_files:
        for name, segs in load_spu_file(p):
            ev += spu_events(name, segs)
    waits, sigs, edges, unmatched = build(ev)
    cyc = sccs(edges)
    cycles = []
    for comp in cyc:
        cs = set(comp)
        cycles.append({"functions": comp, "edges": [{"waiter": a, "signaller": b, "objects": sorted(o)}
                                                    for a in comp for b, o in sorted(edges.get(a, {}).items()) if b in cs]})
    return {"events": ev, "objects": {o: {"waiters": sorted(waits.get(o, ())), "signallers": sorted(sigs.get(o, ()))}
                                      for o in sorted(set(waits) | set(sigs))},
            "edges": [{"waiter": a, "signaller": b, "objects": sorted(o)} for a, v in sorted(edges.items()) for b, o in sorted(v.items())],
            "cycles": cycles, "unmatched_waits": unmatched,
            "counts": {"sync_sites": len(ev), "objects": len(set(waits) | set(sigs)), "wait_edges": sum(len(v) for v in edges.values()),
                       "cycles": len(cycles), "unmatched_waits": len(unmatched),
                       "spu_sites": sum(1 for e in ev if e["actor"].startswith("spu:"))}}


def render(res):
    c = res["counts"]
    L = ["# wait-graph report", "", "Static evidence from ELF bytes + proven funcmap names (no emulator).", "",
         "| Count | Value |", "|---|---|"] + ["| %s | %d |" % (k, v) for k, v in c.items()] + ["", "## Wait cycles", ""]
    for i, cy in enumerate(res["cycles"], 1):
        L.append("%d. %s" % (i, " -> ".join(cy["functions"] + cy["functions"][:1])))
        for e in cy["edges"]:
            L.append("   - %s waits on %s signalled by %s" % (e["waiter"], ", ".join(e["objects"]), e["signaller"]))
    if not res["cycles"]:
        L.append("none")
    L += ["", "## Waits with no static signaller", ""]
    L += ["- %s at %s (%s): %s" % (u["waiter"], u["pc"], u["api"], u["reason"]) for u in res["unmatched_waits"]] or ["none"]
    L += ["", "## Objects", ""]
    L += ["- %s  waiters=%s  signallers=%s" % (o, v["waiters"], v["signallers"]) for o, v in res["objects"].items()]
    return "\n".join(L) + "\n"


def run(elf_path, funcmap_path, spu=(), out=None, toc=None):
    from .elfio import Elf
    ins = [elf_path, funcmap_path] + list(spu)
    with outputs.guard(ins) as g:
        elf = Elf(elf_path)
        with open(funcmap_path, encoding="utf-8") as f:
            d = json.load(f)
        rows = d["rows"] if isinstance(d, dict) else d
        res = analyse(elf, rows, spu, toc)
        dd = outputs.out_dir(out, "wait_graph", ins)
        w = outputs.Writer(dd, ins)
        w.json("wait_graph.json", res)
        w.text("wait_graph.md", render(res))
    out_ = dict(res["counts"], out_dir=dd, originals_unchanged=not g.changed)
    return out_
