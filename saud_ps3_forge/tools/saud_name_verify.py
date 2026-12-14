# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""SAUD Name Verifier (verification only).

Checks whether function names in a SAUD Sword function map (funcmap_result.json) and in a Basalt
suggested-names file agree with what the code bytes actually do. Every claim is re-derived from the
ELF bytes with this tool's own small PowerPC decoder (independent of the hub namer), and the tool writes
ONLY a new report (.md + .csv + .json) in its own folder. It never edits the map, colours, or any file.

Statuses:
  verified      code evidence (bytes / ELF tables) agrees with the checked claims of the name
  mismatch      code evidence contradicts a claim of the name (reason given)
  unverifiable  no code evidence either way

Usage:
  python saud_name_verify.py --game BLUS30471
  python saud_name_verify.py --game BLJM60313_b625d7 [--elf <EBOOT.elf>]
Options: --hub DIR  --out DIR  --suggested JSONL  --basalt N (AI 2nd opinion on N samples, default 0)  --no-selftest
"""
import argparse, collections, csv, hashlib, json, os, random, re, struct, sys, time, urllib.request

TOOL = "SAUD Name Verifier"
VER = "1.1"
HUB = os.environ.get("SAUD_HUB_DIR") or os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "saud_hub"))
HERE = os.path.dirname(os.path.abspath(__file__))

BLR, BCTR, BCTRL, SC = 0x4E800020, 0x4E800420, 0x4E800421, 0x44000002
MFLR0, MTLR0 = 0x7C0802A6, 0x7C0803A6
NID_SUFFIX = bytes.fromhex("6759659904250490566427499489741A")
GREEN_NAMES, IMPORT_NAMES = set(), set()


# ----------------------------------------------------------------------------- ELF (64-bit big-endian)
class Elf:
    def __init__(self, path):
        self.path = path
        b = self.b = open(path, "rb").read()
        if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 2:
            raise ValueError("not an ELF64 big-endian file: " + path)
        self.sha256 = hashlib.sha256(b).hexdigest()
        self.entry, phoff, shoff = struct.unpack(">QQQ", b[24:48])
        phentsize, phnum = struct.unpack(">HH", b[54:58])
        self.segs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            ptype, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack(">IIQQQQQQ", b[o:o + 56])
            if ptype == 1 and filesz:
                self.segs.append((vaddr, filesz, memsz, off, flags))
        self.stub_records = []

    def read(self, va, n):
        for (v, fs, ms, off, fl) in self.segs:
            if v <= va and va + n <= v + fs:
                return self.b[off + va - v: off + va - v + n]
        return None

    def u32(self, va):
        r = self.read(va, 4)
        return struct.unpack(">I", r)[0] if r else None

    def words(self, va, n):
        r = self.read(va, 4 * n)
        return list(struct.unpack(">%dI" % n, r)) if r else None

    def cstr(self, va, maxn=64):
        r = self.read(va, 1)
        if r is None:
            return None
        out = bytearray()
        while len(out) < maxn:
            c = self.read(va + len(out), 1)
            if not c or c == b"\0":
                break
            out += c
        return out.decode("latin1")

    def import_slots(self):
        """Find the 0x2C-byte sceLibStub records by shape (works with stripped section names):
        +0 size 0x2C, +6 u16 count, +0x10 module-name ptr, +0x14 NID table ptr, +0x18 slot table ptr.
        -> {slot_va: (module, nid)}"""
        out = {}
        for (v, fs, ms, off, fl) in self.segs:
            b = self.b[off:off + fs]
            for i in range(0, len(b) - 0x2C, 4):
                if b[i] != 0x2C or b[i + 1] != 0:
                    continue
                nfun = struct.unpack(">H", b[i + 6:i + 8])[0]
                if not (1 <= nfun <= 4096):
                    continue
                mptr, nidt, slott = struct.unpack(">III", b[i + 0x10:i + 0x1C])
                mod = self.cstr(mptr)
                if not mod or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{1,63}", mod):
                    continue
                nids, sl = self.read(nidt, 4 * nfun), self.read(slott, 4 * nfun)
                if nids is None or sl is None:
                    continue
                self.stub_records.append((v + i, mod, nfun))
                for k in range(nfun):
                    out[slott + 4 * k] = (mod, struct.unpack(">I", nids[4 * k:4 * k + 4])[0])
        return out


def nid_of(name):
    return struct.unpack("<I", hashlib.sha1(name.encode("latin1") + NID_SUFFIX).digest()[:4])[0]


# ----------------------------------------------------------------------------- tiny PPC decoder
def s16(x):
    return x - 0x10000 if x & 0x8000 else x


def op(w):
    return w >> 26


def xo(w):
    return (w >> 1) & 0x3FF


def branch(w, pc):
    """-> (kind, target, link, conditional) or None. kind: 'b','bc','blr','bctr'."""
    o = op(w)
    if o == 18:
        li = w & 0x03FFFFFC
        if li & 0x02000000:
            li -= 0x04000000
        return ("b", li if w & 2 else (pc + li) & 0xFFFFFFFF, bool(w & 1), False)
    if o == 16:
        bd = w & 0xFFFC
        if bd & 0x8000:
            bd -= 0x10000
        bo = (w >> 21) & 31
        return ("bc", bd if w & 2 else (pc + bd) & 0xFFFFFFFF, bool(w & 1), (bo & 0x14) != 0x14)
    if o == 19 and xo(w) in (16, 528):
        bo = (w >> 21) & 31
        return ("blr" if xo(w) == 16 else "bctr", None, bool(w & 1), (bo & 0x14) != 0x14)
    return None


STORE_D = {36: "u32", 37: "u32", 38: "u8", 39: "u8", 44: "u16", 45: "u16", 52: "f32", 53: "f32", 54: "f64", 55: "f64"}
LOAD_D = {32: "u32", 33: "u32", 34: "u8", 35: "u8", 40: "u16", 41: "u16", 42: "s16", 43: "s16", 48: "f32", 49: "f32", 50: "f64", 51: "f64"}
STORE_X = {151, 183, 215, 247, 407, 439, 149, 181, 231, 487, 663, 695, 727, 759, 983, 135, 167, 662, 918, 150, 214}
LOAD_X = {23, 55, 87, 119, 279, 311, 343, 375, 21, 53, 103, 359, 535, 567, 599, 631, 20, 84, 534, 790, 7, 39, 71}
TBITS = {"u8": 8, "u16": 16, "s16": 16, "u32": 32, "s32": 32, "u64": 64, "f32": 32, "f64": 64}


def store_info(w):
    """-> (type, base_reg, disp, rs) for any store (D, DS and X forms) or None."""
    o = op(w)
    rs, ra = (w >> 21) & 31, (w >> 16) & 31
    if o in STORE_D:
        return (STORE_D[o], ra, s16(w & 0xFFFF), rs)
    if o == 62 and (w & 3) in (0, 1):
        return ("u64", ra, s16(w & 0xFFFC), rs)
    if o == 31 and xo(w) in STORE_X:
        return ("v128" if xo(w) in (231, 487) else "x", ra, None, rs)
    return None


def load_info(w):
    o = op(w)
    rt, ra = (w >> 21) & 31, (w >> 16) & 31
    if o in LOAD_D:
        return (LOAD_D[o], ra, s16(w & 0xFFFF), rt)
    if o == 58 and (w & 3) in (0, 1, 2):
        return ("u64" if (w & 3) != 2 else "s32", ra, s16(w & 0xFFFC), rt)
    if o == 31 and xo(w) in LOAD_X:
        return ("x", ra, None, rt)
    return None


def is_fp(w):
    return op(w) in (59, 63, 48, 49, 50, 51, 52, 53, 54, 55)


def is_fsqrt(w):
    return op(w) in (59, 63) and ((w >> 1) & 0x1F) in (22, 26)


def is_atomic(w):
    return op(w) == 31 and xo(w) in (20, 84, 150, 214, 598)


def reachable(a, ws):
    e = a + 4 * len(ws)
    seen, todo = set(), [a]
    while todo:
        pc = todo.pop()
        while a <= pc < e and pc not in seen:
            seen.add(pc)
            br = branch(ws[(pc - a) // 4], pc)
            if not br:
                pc += 4; continue
            k, t, link, cond = br
            if link or (k in ("blr", "bctr") and cond):
                pc += 4; continue
            if k in ("blr", "bctr"):
                break
            if a <= t < e:
                if cond:
                    todo.append(t); pc += 4; continue
                pc = t; continue
            if cond:
                pc += 4; continue
            break
    return seen


# ----------------------------------------------------------------------------- function facts (reachable code only)
class Fn:
    def __init__(self, a, ws_all):
        seen = reachable(a, ws_all)
        last = max(seen) if seen else a
        ws = ws_all[:(last - a) // 4 + 1]
        self.dead_tail = len(ws_all) - len(ws)          # words after the last reachable exit (other code in the boundary)
        self.a, self.ws, self.n = a, ws, len(ws)
        self.e = a + 4 * len(ws)
        self.calls, self.tails, self.out = [], [], set()
        self.condb, self.backedge = 0, False
        self.indirect = any(w in (BCTR, BCTRL) or (op(w) == 19 and xo(w) == 528) for w in ws)
        self.sc = ws.count(SC)
        self.stores, self.loads = [], []
        self.fp = sum(1 for w in ws if is_fp(w))
        self.fsqrt = any(is_fsqrt(w) for w in ws)
        self.atomic = any(is_atomic(w) for w in ws)
        self.vec = any(op(w) == 4 for w in ws)
        for j, w in enumerate(ws):
            pc = a + 4 * j
            br = branch(w, pc)
            if br:
                k, t, link, cond = br
                self.condb += cond
                if t is not None:
                    inside = a <= t < self.e
                    if not inside:
                        self.out.add(t)
                    if k == "b" and link:
                        self.calls.append((pc, t))
                    elif k == "b" and not inside:
                        self.tails.append((pc, t))
                    if inside and t <= pc and not link:
                        self.backedge = True
            si = store_info(w)
            if si:
                self.stores.append((pc,) + si)
            li = load_info(w)
            if li:
                self.loads.append((pc,) + li)
        lw = ws[-1] if ws else 0
        lb = branch(lw, a + 4 * (len(ws) - 1)) if ws else None
        # the last reachable word is not an exit: execution falls through into the next function (acts as a tail call)
        self.fallthrough = bool(ws) and len(ws) == len(ws_all) and not (lb and not lb[2] and not lb[3]) and lw != SC
        self.mem_stores = [s for s in self.stores if s[2] != 1]       # not into the stack frame (r1)
        self.byte_loads = [l for l in self.loads if l[1] == "u8"]

    def paths(self, cap=5000):
        """Entry->exit paths over the body CFG; each path -> (n_calls, n_mem_stores). -> (paths, loop, capped)"""
        a, ws, e = self.a, self.ws, self.e
        res, loop = [], False
        stack = [(a, 0, 0, frozenset())]
        while stack:
            if len(res) >= cap:
                return res, loop, True
            pc, nc, ns, seen = stack.pop()
            while True:
                if not (a <= pc < e):
                    res.append((nc, ns)); break
                if pc in seen:
                    loop = True; break
                seen = seen | {pc}
                w = ws[(pc - a) // 4]
                si = store_info(w)
                if si and si[1] != 1:
                    ns += 1
                br = branch(w, pc)
                if not br:
                    pc += 4; continue
                k, t, link, cond = br
                if link:
                    nc += 1; pc += 4; continue
                if k in ("blr", "bctr"):
                    res.append((nc, ns))
                    if cond:
                        pc += 4; continue
                    break
                if not cond:
                    if a <= t < e:
                        pc = t; continue
                    res.append((nc, ns)); break
                if a <= t < e:
                    stack.append((t, nc, ns, seen))
                else:
                    res.append((nc, ns))
                pc += 4
        return res, loop, False


# ----------------------------------------------------------------------------- claim checkers
class V:
    def __init__(self):
        self.ok, self.bad, self.unk, self.strength = [], [], [], "strong"

    def check(self, cond, good, badtxt):
        (self.ok if cond else self.bad).append(good if cond else badtxt)

    def status(self):
        if self.bad:
            return "mismatch"
        if self.ok and not self.unk:
            return "verified"
        return "unverifiable"


def callee_name_ok(claim, tgt, green):
    if claim == f"func_{tgt:08X}":
        return True, f"callee 0x{tgt:08X}"
    gn = green.get(tgt, {}).get("name")
    if gn and (claim == gn or gn.startswith(claim)):
        return True, f"callee 0x{tgt:08X} is green '{gn}'"
    return False, f"callee 0x{tgt:08X} is '{gn or 'not green (no name)'}', name says '{claim}'"


def check_exact_family(name, f, v, green, xgame):
    mj = re.match(r"^(?:store(\d+)_)?(?:call(\d+)_)?(?:then_)?j_(.+)$", name)
    if mj and not mj.group(3).startswith("func_") and mj.group(3) in GREEN_NAMES:
        st, nc, claim = mj.group(1), mj.group(2), mj.group(3)
        v.check(bool(f.tails) and op(f.ws[-1]) == 18 and not f.ws[-1] & 1, "ends in a tail jump b", "no tail jump b at the end of the body")
        if f.tails:
            ok, why = callee_name_ok(claim, f.tails[-1][1], green)
            v.check(ok, "tail " + why, ("crossgame: " if xgame else "") + "tail " + why)
        v.check(len(f.mem_stores) == int(st or 0), f"{len(f.mem_stores)} non-stack stores",
                f"{len(f.mem_stores)} non-stack stores in bytes, name says {int(st or 0)}")
        v.check(len(f.calls) == int(nc or 0), f"{len(f.calls)} bl calls", f"{len(f.calls)} bl calls in bytes, name says {int(nc or 0)}")
        return True
    m = re.match(r"^(?:store(\d+)_)?(?:call(\d+)_)?then_j_func_([0-9A-F]{8})$", name) or re.match(r"^()()j_func_([0-9A-F]{8})$", name)
    if m:
        st, nc, tgt = m.group(1), m.group(2), int(m.group(3), 16)
        v.check(bool(f.tails) and op(f.ws[-1]) == 18 and not f.ws[-1] & 1, "ends in a tail jump b", "no tail jump b at the end of the body")
        if f.tails:
            tt = f.tails[-1][1]
            v.check(tt == tgt, f"tail jump goes to 0x{tt:08X}", f"tail jump goes to 0x{tt:08X}, name says 0x{tgt:08X}")
        v.check(len(f.mem_stores) == int(st or 0), f"{len(f.mem_stores)} non-stack stores",
                f"{len(f.mem_stores)} non-stack stores in bytes, name says {int(st or 0)}")
        v.check(len(f.calls) == int(nc or 0), f"{len(f.calls)} bl calls", f"{len(f.calls)} bl calls in bytes, name says {int(nc or 0)}")
        return True
    m = re.match(r"^(?:store(\d+)_)?call_(.+?)(?:_x(\d+))?$", name)
    if m and not (re.fullmatch(r"func_[0-9A-F]{8}", m.group(2)) or m.group(2) in GREEN_NAMES or
                  re.fullmatch(r"(sys_[a-z0-9_]+|cell[A-Z]\w+|sce[A-Z]\w+)", m.group(2))):
        m = None
    if m:
        st, callee, xn = m.group(1), m.group(2), m.group(3)
        n_claim = int(xn) if xn else 1
        v.check(len(f.calls) == n_claim, f"{len(f.calls)} bl call(s)", f"{len(f.calls)} bl call(s) in bytes, name says {n_claim}")
        v.check(not f.tails, "no tail jump", "has a tail jump")
        v.check(len(f.mem_stores) == int(st or 0), f"{len(f.mem_stores)} non-stack stores",
                f"{len(f.mem_stores)} non-stack stores in bytes, name says {int(st or 0)}")
        if f.calls:
            ok, why = callee_name_ok(callee, f.calls[-1][1], green)
            v.check(ok, why, ("crossgame: " if xgame else "") + why)
        return True
    m = re.match(r"^store(\d+)_[0-9A-F]{8}$", name)
    if m:
        v.check(not f.calls and not f.tails, "no calls, no tail jump", f"{len(f.calls)} calls / {len(f.tails)} tail jumps present")
        v.check(len(f.mem_stores) == int(m.group(1)), f"{len(f.mem_stores)} non-stack stores",
                f"{len(f.mem_stores)} non-stack stores in bytes, name says {m.group(1)}")
        return True
    if re.match(r"^get_[0-9A-F]{8}$", name):
        v.check(not f.calls and not f.tails and not f.mem_stores, "no calls, no stores (pure getter)",
                f"getter has {len(f.calls)} calls / {len(f.mem_stores)} stores")
        v.check(f.ws[-1] == BLR, "ends in blr", "does not end in blr")
        return True
    return False


def check_sem_family(name, f, v):
    m = re.match(r"^(sem|leaf|pred)(?:(\d+)p)?(?:_call(\d+))?(?:_st(\d+))?_[0-9A-F]{8}_[0-9a-f]{8}$", name)
    if not m:
        return False
    kind, np_, nc, nst = m.group(1), m.group(2), m.group(3), m.group(4)
    paths, loop, capped = f.paths()
    v.check(not loop, "no loop in CFG", "CFG has a loop, evidence says '(no loop)'")
    if capped:
        v.unk.append("path enumeration capped")
        return True
    maxc = max((p[0] for p in paths), default=0)
    maxs = max((p[1] for p in paths), default=0)
    if np_:
        k = int(np_)
        if len(paths) == k:
            v.ok.append(f"{k} path(s) in CFG")
        elif len(paths) < k:
            v.bad.append(f"CFG has only {len(paths)} path(s), name says {k}")
        else:
            v.unk.append(f"CFG has {len(paths)} paths vs {k} named (symbolic pruning of infeasible paths possible)")
    if kind in ("leaf", "pred"):
        v.check(not f.calls and not f.indirect, "leaf: no calls", f"'{kind}' but bytes have {len(f.calls)} bl call(s)")
        if kind == "leaf":
            k = int(nst or 0)
            if maxs == k:
                v.ok.append(f"max {k} non-stack store(s) on a path")
            elif maxs < k:
                v.bad.append(f"at most {maxs} non-stack store(s) on any path, name says {k}")
            else:
                v.unk.append(f"up to {maxs} stores on a CFG path vs {k} named (pruned path)")
        else:
            v.check(not f.mem_stores, "predicate: no stores", f"predicate with {len(f.mem_stores)} store(s)")
            v.check(f.condb >= 1, "predicate has a conditional branch", "predicate without any conditional branch")
    else:
        k = int(nc)
        if maxc == k:
            v.ok.append(f"max {k} call(s) on a path")
        elif maxc < k:
            v.bad.append(f"at most {maxc} call(s) on any path, name says {k}")
        else:
            v.unk.append(f"up to {maxc} calls on a CFG path vs {k} named (pruned path)")
    return True


def check_role_name(base, f, v, green):
    calln = [green.get(t, {}).get("name", "") for t in f.out]
    if base == "shared-epilogue":
        push = any(op(w) == 62 and (w & 3) == 1 and ((w >> 16) & 31) == 1 and ((w >> 21) & 31) == 1 for w in f.ws)
        pop = any((w & 0xFFFF0000) == 0x38210000 for w in f.ws) or any(l[2] == 1 and l[4] == 1 for l in f.loads)
        v.check(not push, "no frame push (runs on the caller's frame)", "has its own frame push (stdu r1): a normal function, not an epilogue")
        v.check(pop and MTLR0 in f.ws and f.ws[-1] == BLR, "frame pop + mtlr + blr", "no frame pop + mtlr + blr at the end")
        if f.calls:
            v.ok.append(f"note: makes {len(f.calls)} call(s) before returning")
    elif base == "toc-thunk":
        v.check(any(((w >> 16) & 31) == 2 or ((w >> 21) & 31) == 2 for w in f.ws), "touches r2 (TOC)", "never touches r2")
        v.check(bool(f.out) or f.indirect, "jumps/calls out", "no branch out")
    elif base == "jump-stub":
        v.check(f.n <= 4 and (bool(f.tails) or f.indirect), f"{f.n} reachable word(s) ending in a jump out", f"{f.n} reachable words / no jump out")
    elif base == "setter":
        v.check(bool(f.mem_stores) and not f.calls, "stores and no calls", "setter without stores or with calls")
    elif base == "global-getter":
        v.check(any(l[2] == 2 for l in f.loads) and not f.mem_stores, "loads off r2 (TOC global), no stores", "no TOC load / has stores")
    elif base in ("sleep-wait", "thread-yield-wait"):
        hit = [n for n in calln if re.search(r"sleep|usleep|yield|wait|timer", n, re.I)]
        if hit:
            v.ok.append("calls " + hit[0])
        elif f.sc:
            v.ok.append("contains sc")
        else:
            v.unk.append("callees not named sleep/yield: " + ", ".join(x or "?" for x in calln[:3]))
    elif base == "lock-sync":
        hit = [n for n in calln if re.search(r"mutex|lock|sema|cond|sync", n, re.I)]
        if hit or f.atomic:
            v.ok.append("lock evidence: " + (hit[0] if hit else "lwarx/stwcx/sync"))
        else:
            v.unk.append("no lock call / atomic instruction")
    else:
        return False
    return True


def tokens(name):
    n = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[_\W]+", n.lower()) if t]


def semantic_checks(name, f, row, green, v, callee_names):
    """Keyword claims (for Basalt/human-style names), checked at depth 1 only."""
    v.strength = "weak"
    tk = set(tokens(name))
    cn = " ".join(callee_names).lower()
    has_str = bool(row.get("strings"))
    strs = " ".join(row.get("strings") or []).lower()
    ctk = set()
    for c in callee_names:
        ctk |= set(tokens(c))
    hits = 0

    def has(*ws):
        return bool(tk & set(ws))

    leafy = not f.calls and not f.indirect and not f.tails and not f.fallthrough
    if has("memcpy", "memmove", "copy", "cpy", "strcpy"):
        hits += 1
        if re.search(r"memcpy|memmove|copy", cn):
            v.ok.append("calls a copy routine")
        elif f.loads and f.mem_stores:
            v.ok.append(f"loads + {len(f.mem_stores)} non-stack stores")
        elif not f.mem_stores and leafy:
            v.bad.append("'copy' name but no stores and no calls")
        else:
            v.unk.append("copy: no own stores, maybe in callees")
    if has("memset", "zero", "clear", "fill", "reset", "bzero"):
        hits += 1
        if f.mem_stores or re.search(r"memset|clear|zero", cn):
            v.ok.append(f"{len(f.mem_stores)} non-stack stores / clear callee")
        elif leafy:
            v.bad.append("'zero/clear/reset' name but no stores and no calls")
        else:
            v.unk.append("clear: stores only possible in callees")
    if has("strlen", "strcmp", "strncmp", "strcpy", "strchr", "string", "str"):
        hits += 1
        if f.byte_loads or has_str or re.search(r"str", cn):
            v.ok.append("byte loads / string refs / string callee")
        elif leafy and not f.loads:
            v.bad.append("string name but no loads and no calls")
        else:
            v.unk.append("string: no byte loads here")
    if has("sqrt", "rsqrt", "sin", "cos", "tan", "atan", "atan2", "matrix", "mtx", "quat", "quaternion", "dot", "cross", "lerp", "fmul", "fadd"):
        hits += 1
        if f.fp or f.fsqrt or f.vec or re.search(r"sqrt|sin|cos|vec|mat", cn):
            v.ok.append("floating-point/vector instructions present")
        elif leafy:
            v.bad.append("FP-maths name but no FP/vector instruction and no calls")
        else:
            v.unk.append("maths: FP only possible in callees")
    if has("mutex", "lock", "unlock", "sema", "semaphore", "lwmutex", "atomic", "spinlock", "lwcond", "cond"):
        hits += 1
        if re.search(r"mutex|lock|sema|cond|sync", cn) or f.atomic:
            v.ok.append("lock callee / atomic instruction")
        elif leafy:
            v.bad.append("lock name but no lock call and no atomic instruction")
        else:
            v.unk.append("lock: not seen at depth 1")
    if has("call", "calls", "dispatch", "invoke", "vtable", "callback", "thunk", "trampoline", "wrapper", "forward", "wrap"):
        hits += 1
        if f.calls or f.tails or f.indirect or f.fallthrough:
            v.ok.append(f"{len(f.calls)} call(s), {len(f.tails)} tail jump(s), indirect={f.indirect}, falls through={f.fallthrough}")
        else:
            v.bad.append("call/dispatch name but no call, no tail jump and no indirect branch")
    for key, pat, alias in (("thread", r"thread", ("thread",)), ("spu", r"spu", ("spu",)),
                            ("fs", r"cellfs|_fs|file", ("fs", "file", "fopen", "fread", "fwrite")),
                            ("pad", r"pad|kb|mouse", ("pad", "keyboard")), ("gcm", r"gcm|rsx", ("gcm", "rsx")),
                            ("audio", r"audio|snd|sound|voice|mic", ("audio", "sound", "snd")),
                            ("net", r"net|np|socket|http|ssl", ("net", "socket", "http", "ssl"))):
        if has(*alias):
            hits += 1
            if re.search(pat, cn) or re.search(pat, strs):
                v.ok.append(f"{key}: direct callee/string agrees")
            else:
                v.unk.append(f"{key}: no {key} callee/string at depth 1")
    if has("print", "printf", "log", "debug", "assert", "error", "trace"):
        hits += 1
        if has_str or re.search(r"print|log", cn):
            v.ok.append("string refs / print callee")
        else:
            v.unk.append("print/log: no string ref")
    first = (tokens(name) or [""])[0]
    if first in ("get", "is", "has", "read", "load", "fetch"):
        hits += 1
        if (f.loads or f.calls) and not f.mem_stores:
            v.ok.append("reads and does not store (getter-shaped)")
        elif f.mem_stores and not f.loads and not f.calls:
            v.bad.append("getter name but only stores, no loads/calls")
        else:
            v.unk.append("getter: also stores")
    if first in ("set", "store", "write", "put"):
        hits += 1
        if f.mem_stores:
            v.ok.append(f"{len(f.mem_stores)} non-stack store(s)")
        elif leafy:
            v.bad.append("setter name but no stores and no calls")
        else:
            v.unk.append("setter: stores only possible in callees")
    if has("init", "create", "alloc", "malloc", "new", "construct", "ctor"):
        hits += 1
        if f.calls or f.mem_stores or f.indirect or f.tails:
            v.ok.append("stores/calls present (init-shaped)")
        else:
            v.bad.append("init/alloc name but no stores and no calls")
    if has("nullsub", "nop", "empty", "noop"):
        hits += 1
        v.check(f.ws == [BLR], "body is a single blr", f"'empty' name but body has {f.n} reachable words")
    for imp in re.findall(r"(cell[A-Z][A-Za-z0-9]+|sys_[a-z0-9_]+|sce[A-Z][A-Za-z0-9]+)", name):
        hits += 1
        if imp.lower() in cn:
            v.ok.append(f"really calls {imp}")
        elif imp in IMPORT_NAMES:
            v.bad.append(f"'{imp}' is a firmware import of this ELF (own stub), but this function does not call it")
        else:
            v.unk.append(f"firmware-style name '{imp}' not called here (could be statically linked library code)")
    common = {t for t in tk & ctk if len(t) >= 4 and t.isalpha() and t not in ("func", "call", "role", "wrapper", "caller", "plus", "leaf", "store")}
    if common:
        hits += 1
        v.ok.append("direct callee name shares: " + ", ".join(sorted(common)[:4]))
    return hits


# ----------------------------------------------------------------------------- per-name check
def verify_name(name, rule, row, f, green, el, slots, sysn):
    v = V()
    xgame = rule == "crossgame"
    if f is None or not f.ws:
        v.unk.append("bytes not readable from the ELF")
        return v
    if rule == "import":
        hi = next((w & 0xFFFF for w in f.ws if op(w) in (15, 25) and ((w >> 21) & 31) == 12), None)
        lo = next((s16(w & 0xFFFF) for w in f.ws if op(w) == 32 and ((w >> 16) & 31) == 12 and ((w >> 21) & 31) == 12), None)
        slot = ((hi << 16) + lo) & 0xFFFFFFFF if hi is not None and lo is not None else None
        v.check(f.indirect and f.ws[-1] == BCTR, "stub ends in bctr", "not an import-stub shape (no bctr)")
        if slot is None or slot not in slots:
            v.bad.append(f"stub loads slot {('0x%08X' % slot) if slot else '?'} which is not in any ELF sceLibStub table")
            return v
        mod, nid = slots[slot]
        mc = re.search(r"import stub of ([^:]+):", row.get("job", ""))
        if mc:
            v.check(mc.group(1) == mod, f"slot 0x{slot:08X} belongs to module '{mod}'", f"slot belongs to module '{mod}', job says '{mc.group(1)}'")
        if nid_of(name) == nid:
            v.ok.append(f"sha1(name+suffix) = NID 0x{nid:08X}")
        else:
            v.unk.append(f"NID 0x{nid:08X} is not sha1('{name}'+suffix): name comes only from a NID table (alias / obfuscated NID)")
        return v
    if rule == "syscall":
        i = f.ws.index(SC) if SC in f.ws else -1
        n = None
        for w in f.ws[:max(i, 0)]:
            if (w & 0xFFFF0000) == 0x39600000:
                n = w & 0xFFFF
        v.check(i >= 0 and n is not None, f"li r11,{n}; sc", "no li r11,N + sc in bytes")
        if n is not None:
            nm = sysn.get(n)
            if nm:
                v.check(name == f"syscall_{nm}", f"lv2 #{n} = {nm} (hub syscall table)", f"lv2 #{n} is {nm}, name says {name}")
            else:
                v.unk.append(f"lv2 #{n} not in table")
        return v
    if rule == "entry":
        opd = el.u32(el.entry)
        v.check(opd == f.a, f"ELF e_entry 0x{el.entry:08X} -> OPD word 0x{opd or 0:08X}", f"e_entry OPD points to 0x{opd or 0:08X}")
        return v
    if re.match(r"^nullsub_[0-9A-F]{8}$", name):
        v.check(f.ws == [BLR], "body is exactly blr", f"body is {f.n} words, not a single blr")
        return v
    m = re.match(r"^return_(m?)(\d+)_[0-9A-F]{8}$", name)
    if m:
        k = int(m.group(2)) * (-1 if m.group(1) else 1)
        ok = f.n == 2 and f.ws[1] == BLR and (f.ws[0] & 0xFFFF0000) == 0x38600000 and s16(f.ws[0] & 0xFFFF) == k
        v.check(ok, f"li r3,{k}; blr", f"bytes {' '.join('%08X' % w for w in f.ws[:3])} are not li r3,{k}; blr")
        return v
    m = re.match(r"^(get|set)_([uf])(\d+)_at_([0-9A-F]+)_[0-9A-F]{8}$", name)
    if m:
        gs, uf, bits, off = m.group(1), m.group(2), int(m.group(3)), int(m.group(4), 16)
        info = (load_info if gs == "get" else store_info)(f.ws[0])
        if not (f.n == 2 and f.ws[1] == BLR and info):
            v.bad.append(f"not a 2-word {'load' if gs == 'get' else 'store'} + blr")
            return v
        typ, ra, d, rt = info
        v.check(ra == 3, "base register r3", f"base register r{ra}, not r3")
        v.check(d == off, f"offset 0x{off:X}", f"offset in bytes 0x{(d or 0) & 0xFFFF:X}, name says 0x{off:X}")
        v.check(TBITS.get(typ) == bits and typ.startswith("f") == (uf == "f"), f"width {typ}", f"access is {typ}, name says {uf}{bits}")
        want = (1 if uf == "f" else 3) if gs == "get" else (1 if uf == "f" else 4)
        v.check(rt == want, f"register {rt}", f"data register {rt}, expected {want}")
        return v
    if rule == "wrapper" or (xgame and name.startswith("wrap_")):
        claim = name[len("wrap_"):]
        v.check(len(f.out) == 1, "exactly one call/jump target out of the body", f"{len(f.out)} distinct targets out of the body")
        v.check(f.n <= 16 and not f.sc, f"{f.n} words, no sc", f"{f.n} words / sc present")
        if len(f.out) == 1:
            t = next(iter(f.out))
            gn = green.get(t, {}).get("name", "")
            v.check(bool(gn) and (claim == gn or gn.startswith(claim)), f"target 0x{t:08X} is green '{gn}'",
                    ("crossgame: " if xgame else "") + f"the only target 0x{t:08X} is '{gn or 'yellow/not green (no name)'}', name says it wraps '{claim}'")
        return v
    m = re.match(r"^role_(wrapper|caller)_of_(.+)_([0-9A-F]{8})$", name)
    if m and rule == "callgreen":
        kind, core = m.group(1), m.group(2)
        trunc = len("role_%s_of_%s" % (kind, core)) >= 90
        plus = None
        if kind == "caller":
            mm = re.match(r"^(.*)_plus_(\d+)$", core)
            if mm:
                core, plus = mm.group(1), int(mm.group(2))
        o = sorted(f.out)
        if kind == "wrapper":
            v.check(len(o) == 1, "1 distinct callee", f"{len(o)} distinct callees in bytes, name says 1")
        elif plus is not None:
            v.check(len(o) == plus + 1, f"{len(o)} distinct callees", f"{len(o)} distinct callees in bytes, name says {plus + 1}")
        else:
            v.check(len(o) >= 2, f"{len(o)} distinct callees (count cut by the 90-char limit)", f"{len(o)} callees, 'caller' needs >= 2")
        v.check(not f.indirect and not f.sc, "no indirect branch, no sc", "indirect branch or sc present")
        if o:
            gn = green.get(o[0], {}).get("name", "")
            ok = bool(gn) and (core == gn or (trunc and (gn.startswith(core) or core.startswith(gn))))
            v.check(ok, f"lowest callee 0x{o[0]:08X} is '{gn}'", f"lowest callee 0x{o[0]:08X} is '{gn or 'not green'}', name says '{core}'")
            notg = [t for t in o if t not in green]
            v.check(not notg, "all callees green", f"{len(notg)} callee(s) not green: " + ", ".join("0x%08X" % t for t in notg[:3]))
        return v
    if rule in ("role", "crossgame", "suggested") and re.match(
            r"^(toc-thunk|sleep-wait|shared-epilogue|thread-yield-wait|lock-sync|jump-stub|setter|global-getter)_[0-9A-F]{8}$", name):
        if check_role_name(re.sub(r"_[0-9A-F]{8}$", "", name), f, v, green):
            return v
    if rule != "suggested" and check_exact_family(name, f, v, green, xgame):
        return v
    if rule != "suggested" and check_sem_family(name, f, v):
        return v
    callee_names = [green.get(t, {}).get("name", "") for t in sorted(f.out)]
    if not semantic_checks(name, f, row, green, v, callee_names):
        v.unk.append("no checkable claim in this name")
    return v


# ----------------------------------------------------------------------------- self-test (does the checker catch wrong names?)
def mutate(name, rng):
    """Return a deliberately wrong variant of a structural name, or None."""
    for pat in (r"store(\d+)_", r"_x(\d+)$", r"(\d+)p_", r"_call(\d+)_", r"_st(\d+)_", r"return_(\d+)_", r"_plus_(\d+)_", r"_u(\d+)_at"):
        m = re.search(pat, name)
        if m:
            n = int(m.group(1))
            new = {8: 16, 16: 32, 32: 8, 64: 32}.get(n, n + 1) if pat == r"_u(\d+)_at" else n + 1
            return name[:m.start(1)] + str(new) + name[m.end(1):]
    m = re.search(r"func_([0-9A-F]{8})", name)
    if m:
        return name[:m.start(1)] + "%08X" % (int(m.group(1), 16) + 4) + name[m.end(1):]
    if name.startswith("nullsub_"):
        return "return_0_" + name[-8:]
    return None


def selftest(results, fn, green, el, slots, sysn, k=300, seed=7):
    rng = random.Random(seed)
    pool = [r for r in results if r["src"] == "green" and r["status"] == "verified" and r["rule"] not in ("import", "syscall", "entry")]
    rng.shuffle(pool)
    tried = caught = 0
    missed = []
    for r in pool:
        if tried >= k:
            break
        bad = mutate(r["name"], rng)
        if not bad or bad == r["name"]:
            continue
        tried += 1
        v = verify_name(bad, r["rule"], {}, fn(r["addr"]), green, el, slots, sysn)
        if v.status() == "mismatch":
            caught += 1
        elif len(missed) < 5:
            missed.append(f"0x{r['addr']:08X} {bad} -> {v.status()}")
    return tried, caught, missed


# ----------------------------------------------------------------------------- inputs
def load_sys(hub):
    sys.path.insert(0, hub)
    try:
        import fcg_engine as F                       # read-only import of the hub's lv2 syscall number table
        return dict(F.SYSCALLS)
    except Exception:
        return {}


def read_suggested(path):
    rows, bad = [], 0
    if not path or not os.path.exists(path):
        return rows, bad, False
    with open(path, encoding="utf-8", errors="replace") as fh:      # read-only; the naming job keeps appending
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
                a = r.get("address", r.get("addr"))
                nm = r.get("suggested_name", r.get("suggested", r.get("name")))
                a = int(a, 16) if isinstance(a, str) else int(a)
            except Exception:
                bad += 1
                continue
            if not nm:
                bad += 1
                continue
            rows.append({"addr": a, "name": str(nm), "confidence": r.get("confidence", ""), "status": r.get("status", ""),
                         "model": r.get("model", "")})
    return rows, bad, True


def basalt_opinion(name, f, url="http://127.0.0.1:8080/v1/chat/completions", timeout=90):
    dis = " ".join("%08X" % w for w in f.ws[:64])
    msg = (f"PowerPC64 big-endian PS3 function, {f.n} words (hex): {dis}\nProposed name: {name}\n"
           f"Does the name match the code? Answer AGREE, DISAGREE or UNSURE, then one short reason.")
    body = json.dumps({"model": "local", "messages": [{"role": "user", "content": msg}], "max_tokens": 80, "temperature": 0}).encode()
    try:
        req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.load(r)
        return j["choices"][0]["message"]["content"].strip().replace("\n", " ")[:200]
    except Exception as e:
        return f"error: {e}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--game", required=True)
    ap.add_argument("--hub", default=HUB)
    ap.add_argument("--elf")
    ap.add_argument("--suggested")
    ap.add_argument("--out", default=os.path.join(HERE, "reports"))
    ap.add_argument("--basalt", type=int, default=0)
    ap.add_argument("--no-selftest", action="store_true")
    a = ap.parse_args()
    t0 = time.time()
    cache = os.path.join(a.hub, "hub_cache", a.game)
    fm = os.path.join(cache, "funcmap_result.json")

    def js(p):
        return json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
    cfg, inp = js(os.path.join(cache, "fcg_config.json")), js(os.path.join(cache, "funcmap_inputs.json"))
    elf_path = a.elf or inp.get("runtime_elf") or cfg.get("elf")
    if not elf_path or not os.path.exists(elf_path):
        sys.exit(f"ELF not found ({elf_path}); pass --elf")
    sug_path = a.suggested or os.path.join(cache, "suggested_names", "suggested_names.jsonl")
    fm_mtime = os.path.getmtime(fm)
    fm_sha = hashlib.sha256(open(fm, "rb").read()).hexdigest()
    d = json.load(open(fm, encoding="utf-8"))
    el = Elf(elf_path)
    slots = el.import_slots()
    sysn = load_sys(a.hub)
    rows = d["rows"]
    byaddr = {int(r["addr"], 16): r for r in rows}
    green = {int(r["addr"], 16): r for r in rows if r["state"] == "green"}
    GREEN_NAMES.update(r["name"] for r in green.values())
    IMPORT_NAMES.update(r["name"] for r in green.values() if r["rule"] == "import")
    fcache = {}

    def fn(addr):
        if addr not in fcache:
            r, f = byaddr.get(addr), None
            if r and int(r["size"]) >= 4:
                ws = el.words(addr, int(r["size"]) // 4)
                f = Fn(addr, ws) if ws else None
            fcache[addr] = f
        return fcache[addr]

    def rec(src, addr, name, rule, v, f, extra=None):
        if v.bad and f and f.dead_tail:
            v.bad.insert(0, f"boundary: only {f.n} of {f.n + f.dead_tail} words are reachable from the entry "
                            f"(the start address is not where this code begins/ends)")
        x = {"src": src, "addr": addr, "name": name, "rule": rule, "status": v.status(),
             "strength": (v.strength if v.status() == "verified" else ""),
             "reason": "; ".join(v.bad), "evidence": "; ".join(e for e in v.ok if e), "open": "; ".join(v.unk),
             "words": f.n if f else 0, "dead_tail_words": f.dead_tail if f else 0, "ai": ""}
        x.update(extra or {})
        return x

    results = []
    for addr, r in green.items():
        f = fn(addr)
        results.append(rec("green", addr, r["name"], r["rule"], verify_name(r["name"], r["rule"], r, f, green, el, slots, sysn), f))
    sug, sug_bad, sug_exists = read_suggested(sug_path)
    latest = {}
    for s in sug:                                  # the last row for an address wins
        latest[s["addr"]] = s
    for addr, s in latest.items():
        r, f = byaddr.get(addr), fn(addr)
        v = V()
        if not r:
            v.unk.append("address is not a function start in the map")
            rule = "basalt"
        elif s.get("status") == "no_idea" or re.fullmatch(r"(sub|leaf|func|fn)_[0-9A-Fa-f]+", s["name"]):
            v.unk.append("Basalt gave no real name (sub_/no_idea)")
            rule = "basalt:no_name"
        else:
            rule = "basalt:" + r.get("state", "")
            v = verify_name(s["name"], "suggested", r, f, green, el, slots, sysn)
        results.append(rec("suggested", addr, s["name"], rule, v, f, {"confidence": s.get("confidence", "")}))
    st = selftest(results, fn, green, el, slots, sysn) if not a.no_selftest else None
    ai_n = 0
    if a.basalt > 0:
        for res in [x for x in results if x["src"] == "suggested" and x["status"] != "verified" and x["rule"] != "basalt:no_name"][:a.basalt]:
            f = fn(res["addr"])
            if f:
                res["ai"] = "AI opinion (Basalt Qwen4, not evidence): " + basalt_opinion(res["name"], f)
                ai_n += 1
    unchanged = hashlib.sha256(open(fm, "rb").read()).hexdigest() == fm_sha and os.path.getmtime(fm) == fm_mtime
    dt = time.time() - t0
    write_reports(a, results, d, el, elf_path, fm, fm_mtime, fm_sha, unchanged, sug_path, sug_exists, len(sug), len(latest),
                  sug_bad, slots, dt, ai_n, st)


def write_reports(a, results, d, el, elf_path, fm, fm_mtime, fm_sha, unchanged, sug_path, sug_exists, nsug, nsug_u, sug_bad,
                  slots, dt, ai_n, st):
    os.makedirs(a.out, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M")
    base = os.path.join(a.out, f"verify_{a.game}_{stamp}")
    cols = ["src", "addr", "name", "rule", "status", "strength", "reason", "evidence", "open", "words", "dead_tail_words", "confidence", "ai"]
    with open(base + ".csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in sorted(results, key=lambda x: (x["src"], x["addr"])):
            w.writerow([r["src"], "0x%08X" % r["addr"]] + [r.get(c, "") for c in cols[2:]])
    cnt = collections.Counter((r["src"], r["status"]) for r in results)
    strong = collections.Counter((r["src"], r["strength"]) for r in results if r["status"] == "verified")
    by_rule = collections.defaultdict(collections.Counter)
    for r in results:
        if r["src"] == "green":
            by_rule[r["rule"]][r["status"]] += 1
    s = d["summary"]
    L = [f"# {TOOL} v{VER}: {a.game} ({s.get('title', '')})", ""]
    L.append(f"- Run: {time.strftime('%Y-%m-%d %H:%M:%S')} Asia/Kuwait (UTC+3); runtime {dt:.1f} s")
    L.append(f"- Map: `{fm}` (v{s.get('version')}, modified {time.strftime('%Y-%m-%d %H:%M', time.localtime(fm_mtime))}, "
             f"sha256 {fm_sha[:16]}...); read-only, unchanged after the run: {unchanged}")
    L.append(f"- Code: `{elf_path}` sha256 {el.sha256[:16]}...; {len(el.stub_records)} sceLibStub records, {len(slots)} import slots")
    L.append(f"- Suggested names: `{sug_path}` exists={sug_exists}; {nsug} rows read, {nsug_u} distinct addresses, {sug_bad} bad lines")
    L.append(f"- AI second opinions: {ai_n} (labelled 'AI opinion', never counted as evidence)")
    if st:
        L.append(f"- Self-test: {st[1]} of {st[0]} deliberately wrong names were caught as mismatch"
                 + (f" (missed e.g. {st[2][0]})" if st[2] else ""))
    L += ["", "## Counts", "", "| source | verified (strong) | verified (weak) | mismatch | unverifiable | total |", "|---|---|---|---|---|---|"]
    for src in ("green", "suggested"):
        t = sum(v for (k, _), v in cnt.items() if k == src)
        L.append(f"| {src} | {strong[(src, 'strong')]} | {strong[(src, 'weak')]} | {cnt[(src, 'mismatch')]} | {cnt[(src, 'unverifiable')]} | {t} |")
    L += ["", "strong = exact structural re-derivation from bytes/ELF tables; weak = keyword or callee-name agreement at depth 1 only.", ""]
    L += ["## Per green rule", "", "| rule | total | verified | mismatch | unverifiable | verified % |", "|---|---|---|---|---|---|"]
    for rule, c in sorted(by_rule.items(), key=lambda kv: kv[1]["verified"] / max(1, sum(kv[1].values()))):
        t = sum(c.values())
        L.append(f"| {rule} | {t} | {c['verified']} | {c['mismatch']} | {c['unverifiable']} | {100.0 * c['verified'] / t:.1f}% |")
    for src in ("green", "suggested"):
        rs = collections.Counter(re.sub(r"0x[0-9A-F]{8}|\d+|'[^']*'", "N", r["reason"].split(";")[0])[:100]
                                 for r in results if r["status"] == "mismatch" and r["src"] == src)
        L += ["", f"## {src}: mismatch reasons (grouped)", ""] + [f"- {v} x {k}" for k, v in rs.most_common(12)]
        L += ["", f"## {src}: mismatches (first 40)", "", "| addr | rule | name | reason |", "|---|---|---|---|"]
        for r in [x for x in sorted(results, key=lambda x: x["addr"]) if x["status"] == "mismatch" and x["src"] == src][:40]:
            L.append(f"| 0x{r['addr']:08X} | {r['rule']} | `{r['name'][:60]}` | {r['reason'][:160]} |")
        ur = collections.Counter(re.sub(r"0x[0-9A-F]{8}|\d+|'[^']*'", "N", r["open"].split(";")[0])[:100]
                                 for r in results if r["status"] == "unverifiable" and r["src"] == src)
        L += ["", f"## {src}: unverifiable reasons (grouped)", ""] + [f"- {v} x {k}" for k, v in ur.most_common(10)]
    L += ["", "## Method and limits", "",
          "- Every claim is re-derived from the ELF bytes by this tool's own PowerPC decoder, not by the hub namer's code.",
          "- Only code reachable from the function entry is used; words after the last exit are counted as 'dead_tail_words' (boundary issue).",
          "- Structural names are checked exactly: bytes, offsets, widths, call/tail targets, store counts, callee names, NID hash.",
          "- sem/leaf path, call and store counts use a plain CFG. More CFG paths than named = unverifiable (the namer prunes infeasible "
          "paths symbolically); fewer = mismatch. The 8-hex summary hash at the end of those names cannot be re-checked here.",
          "- 'verified' means the name's claim agrees with the code. It does NOT prove the game-level purpose of the function.",
          "- Basalt names are mostly purpose words; they are checked only at depth 1 (own instructions, direct callees, string refs) = weak.",
          "- Syscall number->name uses the hub's syscall table (same source as the namer); the number itself comes from bytes.",
          "- The suggested file is read while the naming job is still appending to it; re-run later for the new rows."]
    open(base + ".md", "w", encoding="utf-8-sig").write("\n".join(L) + "\n")
    summ = {"tool": TOOL, "version": VER, "game": a.game, "runtime_s": round(dt, 1), "map_unchanged": unchanged,
            "counts": {f"{k[0]}_{k[1]}": v for k, v in cnt.items()}, "verified_strength": {f"{k[0]}_{k[1]}": v for k, v in strong.items()},
            "by_rule": {k: dict(v) for k, v in by_rule.items()}, "suggested_rows": nsug, "suggested_addresses": nsug_u,
            "selftest": {"tried": st[0], "caught": st[1], "missed_examples": st[2]} if st else None}
    json.dump(summ, open(base + ".json", "w", encoding="utf-8"), indent=1)
    print(base + ".md")
    print(base + ".csv")
    print(json.dumps(summ))


if __name__ == "__main__":
    main()
