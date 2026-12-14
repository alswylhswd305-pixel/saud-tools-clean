# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Added 2026-12-13 (Claude side pass, staged copy; needs Saud's OK before it goes into the live forge).
"""C++ class names for functions, from the ELF's own RTTI + vtables (Itanium C++ ABI, 32-bit pointers, PS3 OPD).

Facts only, no guessing:
  1. type-name strings: NUL-terminated mangled names whose length prefixes parse exactly (e.g. 14EffectsConduit,
     N14EffectsConduit21WaterEffectsSubsystemE); templates/special names are kept as raw text, never demangled loosely;
  2. typeinfo object TI: an aligned word == name address, TI = that word's address - 4 (TI = [vptr][name ptr]...);
  3. vtable: an aligned word Q == TI whose previous word (offset_to_top) is 0 or a small negative multiple of 4;
     the virtual slots start at Q+4 and run while each word is an OPD descriptor (code in an executable segment,
     TOC word in the known TOC set);
  4. single-base (__si) and multi-base (__vmi) typeinfo layouts give the base classes when the base pointers are
     themselves found typeinfo objects.
Output per function: every (class, slot, vtable) that lists it, plus the defining class when one listing class is
an ancestor of all the others.
"""
import re
import struct

_ID = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")


def _parse_source_name(s, i):
    j = i
    while j < len(s) and 48 <= s[j] <= 57:
        j += 1
    if j == i:
        return None
    n = int(s[i:j])
    if n <= 0 or j + n > len(s):
        return None
    ident = s[j:j + n]
    if not _ID.fullmatch(ident):
        return None
    return ident.decode("ascii"), j + n


def demangle_type(s):
    """b'14EffectsConduit' -> 'EffectsConduit'; b'N1A1BE' -> 'A::B'. None if not an exact simple/nested name."""
    if not s:
        return None
    if s[:1] == b"N":
        i, parts = 1, []
        while i < len(s) and s[i:i + 1] != b"E":
            r = _parse_source_name(s, i)
            if r is None:
                return None
            parts.append(r[0])
            i = r[1]
        if i != len(s) - 1 or len(parts) < 2:
            return None
        return "::".join(parts)
    r = _parse_source_name(s, 0)
    if r is None or r[1] != len(s):
        return None
    return r[0]


class Rtti:
    def __init__(self, elf, toc_values, max_name=200):
        self.elf = elf
        self.tocs = set(toc_values)
        self.exe = [(va, end) for va, end, off, fl in elf.segs if fl & 1]
        self.names = {}       # name string addr -> class name
        self.ti = {}          # typeinfo addr -> class name
        self.bases = {}       # typeinfo addr -> [base typeinfo addr]
        self.vtables = []     # dicts
        self.func = {}        # code addr -> [(class, slot, vtable addr, offset_to_top)]
        self._scan(max_name)

    def _is_code(self, a):
        return any(va <= a < end for va, end in self.exe)

    def _words(self):
        for va, end, off, fl in self.elf.segs:
            n = (end - va) // 4
            ws = struct.unpack(">%dI" % n, self.elf.b[off:off + 4 * n])
            yield va, ws

    def _scan(self, max_name):
        b = self.elf.b
        # 1. type-name strings
        for va, end, off, fl in self.elf.segs:
            seg = b[off:off + (end - va)]
            for m in re.finditer(rb"(?<=\x00)(N?[0-9][0-9A-Za-z_]{1,%d}E?)\x00" % max_name, seg):
                nm = demangle_type(m.group(1))
                if nm:
                    self.names[va + m.start(1)] = nm
        # 2. typeinfo objects / 3. vtables
        allw = list(self._words())
        ref = {}
        for va, ws in allw:
            for k, w in enumerate(ws):
                if w in self.names:
                    ref.setdefault(w, []).append(va + 4 * k)
        for na, places in ref.items():
            for p in places:
                self.ti[p - 4] = self.names[na]
        tiset = set(self.ti)
        for va, ws in allw:
            n = len(ws)
            for k, w in enumerate(ws):
                if w in tiset and k >= 1:
                    q = va + 4 * k
                    ott = ws[k - 1]
                    ott_s = ott - (1 << 32) if ott & 0x80000000 else ott
                    if not (ott_s == 0 or (-0x10000 <= ott_s < 0 and ott_s % 4 == 0)):
                        continue
                    slots = []
                    j = k + 1
                    while j < n and len(slots) < 2048:
                        d = ws[j]
                        code = self.elf.u32(d)
                        toc = self.elf.u32(d + 4) if code is not None else None
                        if code is None or toc not in self.tocs or not self._is_code(code):
                            break
                        slots.append(code)
                        j += 1
                    if not slots:
                        continue
                    cls = self.ti[w]
                    vt = {"vtable": q - 4, "typeinfo": w, "class": cls, "offset_to_top": ott_s, "slots": slots}
                    self.vtables.append(vt)
                    for i, f in enumerate(slots):
                        self.func.setdefault(f, []).append((cls, i, q - 4, ott_s))
        # 4. bases
        for t in tiset:
            w2 = self.elf.u32(t + 8)
            if w2 in tiset:
                self.bases[t] = [w2]
                continue
            cnt = self.elf.u32(t + 12)
            if cnt is not None and 1 <= cnt <= 16:
                bl = [self.elf.u32(t + 16 + 8 * i) for i in range(cnt)]
                if bl and all(x in tiset for x in bl):
                    self.bases[t] = bl
        self.ti_by_class = {}
        for t, c in self.ti.items():
            self.ti_by_class.setdefault(c, set()).add(t)

    def ancestors(self, cls):
        out, todo = set(), list(self.ti_by_class.get(cls, ()))
        while todo:
            t = todo.pop()
            for bt in self.bases.get(t, ()):
                c = self.ti.get(bt)
                if c and c not in out:
                    out.add(c)
                    todo.extend(self.ti_by_class.get(c, ()))
        return out

    def classes_of(self, f):
        """-> {'listed_in': [...], 'defining_class': str|None, 'why': str}"""
        L = self.func.get(f)
        if not L:
            return None
        cl = sorted({c for c, _, _, _ in L})
        defining, why = None, ""
        if len(cl) == 1:
            defining, why = cl[0], "listed only in %s vtable(s)" % cl[0]
        else:
            for c in cl:
                if all(o == c or c in self.ancestors(o) for o in cl):
                    defining, why = c, "%s is a base of every other listing class" % c
                    break
            if defining is None:
                why = "listed by %d classes with no common base found in RTTI" % len(cl)
        return {"listed_in": [{"class": c, "slot": s, "vtable": "0x%08X" % v, "offset_to_top": o} for c, s, v, o in L],
                "defining_class": defining, "why": why}

    def summary(self):
        return {"type_names": len(self.names), "typeinfo_objects": len(self.ti), "vtables": len(self.vtables),
                "functions_in_vtables": len(self.func), "classes_with_bases": len(self.bases)}
