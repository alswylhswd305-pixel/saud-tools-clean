# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""union_boundary_review_tool.py - READ-ONLY review of the 8 P5_UNION parent/chunk pairs of pass 2 (BCES00301).
Reads: the pass-2 side map and the ELF copy (both opened 'rb'/read-only). Writes ONLY the json given as argv[1].
Run with a python that has capstone, e.g. the side_4tool_json_stage .venv python, using -B (no pycache)."""
import bisect, glob, hashlib, json, os, re, struct, sys
import capstone

MAP = r'%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213\pass2\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json'
ELF = r'%SAUD_WORK_DIR%\ratchet_fixall_20261211\jt\elf_copy\EBOOT_copy.elf'
CPP = r'%SAUD_CODEX_DIR%\ps3recomp-v020-test\SAUD_Universal_Recomp\BCES00301\BCES00301\project\recompiled'
PAIRS = [(0x00560238,0x00560294),(0x00561840,0x00561CA4),(0x00700FC8,0x00701014),(0x0070EFE8,0x0070F0BC),
         (0x007101C0,0x007101E4),(0x00710348,0x007103C4),(0x00714240,0x007143CC),(0x007170D0,0x007170DC)]
out_path = sys.argv[1]

d = open(ELF,'rb').read()
elf_sha = hashlib.sha256(d).hexdigest().upper()
phoff = struct.unpack('>Q', d[0x20:0x28])[0]; n = struct.unpack('>H', d[0x38:0x3A])[0]
segs = []
for i in range(n):
    t,fl,off,va,pa,fs,ms,al = struct.unpack('>IIQQQQQQ', d[phoff+56*i:phoff+56*i+56])
    if t == 1 and fs: segs.append((va, va+fs, off, fl))
def rd(a, k):
    for va,end,off,fl in segs:
        if va <= a and a+k <= end: return d[off+a-va: off+a-va+k]
    return None
def u32(a):
    r = rd(a,4); return struct.unpack('>I', r)[0] if r else None

rows = json.load(open(MAP, encoding='utf-8'))['rows']
starts = [int(r['addr'],16) for r in rows]; assert starts == sorted(starts)
def row_of(a):
    k = bisect.bisect_right(starts, a)-1
    if k >= 0:
        r = rows[k]
        if a < int(r['end'],16): return r
    return None
def rowi(a):
    k = bisect.bisect_left(starts, a)
    return k if k < len(starts) and starts[k] == a else None

# --- scan every executable segment once: all direct branches (b / bc) -> target, and data words equal to a chunk address
chunks = {c for _,c in PAIRS}
parents = {p for p,_ in PAIRS}
want = chunks | parents
brefs = {a: [] for a in want}          # direct branches that land exactly on this address
for va,end,off,fl in segs:
    if not (fl & 1): continue
    for a in range(va, end, 4):
        w = struct.unpack('>I', d[off+a-va: off+a-va+4])[0]
        op = w >> 26
        if op == 18:
            li = w & 0x03FFFFFC
            if li & 0x02000000: li -= 0x04000000
            t = li if (w & 2) else a + li
            kind = 'bl' if (w & 1) else 'b'
        elif op == 16:
            bd = w & 0xFFFC
            if bd & 0x8000: bd -= 0x10000
            t = bd if (w & 2) else a + bd
            kind = 'bcl' if (w & 1) else 'bc'
        else: continue
        t &= 0xFFFFFFFF
        if t in brefs: brefs[t].append((a, kind, w))
# data words (4-byte aligned in any segment, 8-byte doublewords) equal to the address: OPD entries, vtables, jump tables
drefs = {a: [] for a in want}
for va,end,off,fl in segs:
    blob = d[off: off+(end-va)]
    for a in want:
        b4 = struct.pack('>I', a)
        i = blob.find(b4)
        while i != -1:
            if i % 4 == 0: drefs[a].append(va+i)
            i = blob.find(b4, i+1)

cs = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)
def dis(a, e):
    res = []
    for p in range(a, e, 4):
        one = list(cs.disasm(rd(p,4) or b'', p))
        w = u32(p)
        if one: res.append((p, w, one[0].mnemonic, one[0].op_str))
        else: res.append((p, w, '.long', '0x%08X' % w))
    return res
def terminator(w):
    if w == 0x4E800020: return 'blr'
    if w == 0x4E800420: return 'bctr'
    if (w >> 26) == 18 and not (w & 1): return 'b'          # unconditional branch (tail jump)
    return None

# lifted C++: every reference to func_<ADDR> in the recompiled dir
cpp_files = sorted(glob.glob(os.path.join(CPP, '*.cpp')))
cpp_text = {}
for f in cpp_files:
    cpp_text[os.path.basename(f)] = open(f, encoding='utf-8', errors='replace').read().split('\n')

result = {'elf': ELF, 'elf_sha256': elf_sha, 'map': MAP, 'pairs': []}
for P, C in PAIRS:
    rp, rc = row_of(P), row_of(C)
    ps_, pe = int(rp['addr'],16), int(rp['end'],16)
    cs_, ce = int(rc['addr'],16), int(rc['end'],16)
    ip, ic = rowi(P), rowi(C)
    pd, cd = dis(ps_, pe), dis(cs_, ce)
    # how does control reach the chunk from the parent?
    last = pd[-1]
    term = terminator(last[1])
    in_branches = []                       # branches inside the parent body that land in the chunk range
    for (a,w,m,o) in pd:
        op = w >> 26
        if op in (18,16):
            if op == 18:
                li = w & 0x03FFFFFC
                if li & 0x02000000: li -= 0x04000000
                t = li if (w & 2) else a+li
            else:
                bd = w & 0xFFFC
                if bd & 0x8000: bd -= 0x10000
                t = bd if (w & 2) else a+bd
            t &= 0xFFFFFFFF
            if cs_ <= t < ce:
                in_branches.append({'at': '0x%08X' % a, 'insn': (m+' '+o).strip(), 'target': '0x%08X' % t, 'is_call': bool(w & 1)})
    # references to the chunk entry from outside parent+chunk
    ext_b = [x for x in brefs[C] if not (ps_ <= x[0] < ce)]
    int_b = [x for x in brefs[C] if (ps_ <= x[0] < ce)]
    ext_d = [a for a in drefs[C]]
    # branches from OUTSIDE into the chunk interior (not its entry) - scan only the 3 words of the chunk
    interior = []
    for (a,w,m,o) in cd[1:]:
        pass
    # branches from the chunk body: where do they go
    c_targets = []
    for (a,w,m,o) in cd:
        op = w >> 26
        if op in (18,16):
            if op == 18:
                li = w & 0x03FFFFFC
                if li & 0x02000000: li -= 0x04000000
                t = li if (w & 2) else a+li
            else:
                bd = w & 0xFFFC
                if bd & 0x8000: bd -= 0x10000
                t = bd if (w & 2) else a+bd
            t &= 0xFFFFFFFF
            tr = row_of(t)
            c_targets.append({'at': '0x%08X' % a, 'insn': (m+' '+o).strip(), 'target': '0x%08X' % t,
                              'target_row': (tr['addr'], tr.get('name','')[:50]) if tr else None, 'is_call': bool(w & 1)})
    ctrm = terminator(cd[-1][1])
    # next map row after the chunk
    nxt = rows[ic+1] if ic is not None and ic+1 < len(rows) else None
    prev_ = rows[ip-1] if ip else None
    # lifted C++
    cname = 'func_%08X' % C; pname = 'func_%08X' % P
    cpp_refs = []
    for fn, lines in cpp_text.items():
        for i, ln in enumerate(lines):
            if cname in ln: cpp_refs.append({'file': fn, 'line': i+1, 'text': ln.strip()[:140]})
    cpp_def = [r for r in cpp_refs if re.search(r'(void|static)\s+' + cname + r'\s*\(', r['text'])]
    cpp_use = [r for r in cpp_refs if r not in cpp_def and not r['text'].startswith('//')]
    # prologue-like first word of the chunk?
    first = cd[0]
    prolog = first[2] in ('mflr',) or first[2].startswith('stdu') or (first[2].startswith('std') and 'r1' in first[3] and 'r0' in first[3]) or first[2] == 'stwu'
    # does the parent have its own outside callers (informational)
    parent_callers = [x for x in brefs[P]]
    result['pairs'].append({
        'parent_start': '0x%08X' % ps_, 'parent_end': '0x%08X' % pe, 'parent_size': pe-ps_, 'parent_rule': rp.get('rule'),
        'parent_name': rp.get('name'),
        'chunk_start': '0x%08X' % cs_, 'chunk_end': '0x%08X' % ce, 'chunk_size': ce-cs_, 'chunk_rule': rc.get('rule'),
        'gap_bytes': cs_-pe,
        'adjacent_rows': (ic == ip+1),
        'parent_last_insn': '0x%08X %08X %s %s' % (last[0], last[1], last[2], last[3]),
        'parent_last_is_terminator': term,
        'flow_parent_to_chunk': ('fall_through' if term is None else 'parent_ends_with_%s_no_fall_through' % term) + ('+direct_branch_into_chunk' if in_branches else ''),
        'branches_from_parent_into_chunk': in_branches,
        'external_direct_branches_to_chunk_entry': [{'at': '0x%08X' % a, 'kind': k, 'in_row': (row_of(a) or {}).get('addr')} for a,k,w in ext_b],
        'internal_direct_branches_to_chunk_entry': [{'at': '0x%08X' % a, 'kind': k} for a,k,w in int_b],
        'data_words_equal_chunk_addr': ['0x%08X' % a for a in ext_d],
        'chunk_disasm': ['%08X  %08X  %s %s' % (a,w,m,o) for a,w,m,o in cd],
        'chunk_first_insn_looks_like_prologue': bool(prolog),
        'chunk_branch_targets': c_targets,
        'chunk_last_is_terminator': ctrm,
        'parent_tail_disasm': ['%08X  %08X  %s %s' % (a,w,m,o) for a,w,m,o in pd[-6:]],
        'prev_row': (prev_['addr'], prev_['end'], prev_['state']) if prev_ else None,
        'next_row_after_chunk': (nxt['addr'], nxt['end'], nxt['state'], (nxt.get('name') or '')[:50]) if nxt else None,
        'parent_has_outside_direct_callers': len(parent_callers),
        'parent_data_refs': ['0x%08X' % a for a in drefs[P]],
        'lifted_cpp_chunk_def': cpp_def[:2],
        'lifted_cpp_chunk_uses': cpp_use[:6],
        'lifted_cpp_chunk_use_count': len(cpp_use),
    })

# ---------- extra checks (v2) ----------
NR = {0x724FFC: 'toc veneer -> 0x006F28A8 (exit)', 0x6F28A8: 'exit', 0x6F8DB0: '_Exit', 0x705B60: 'fatal-print then exit', 0x717050: 'wrapper: handler then 0x705B60 (second row 0x717088)', 0x7101F0: 'bctrl then bl 0x705B60'}
def decode_branch(a, w):
    op = w >> 26
    if op == 18:
        li = w & 0x03FFFFFC
        if li & 0x02000000: li -= 0x04000000
        return ('b', (li if (w & 2) else a+li) & 0xFFFFFFFF, bool(w & 1))
    if op == 16:
        bd = w & 0xFFFC
        if bd & 0x8000: bd -= 0x10000
        return ('bc', (bd if (w & 2) else a+bd) & 0xFFFFFFFF, bool(w & 1))
    return None
def reach(P, lo, hi):
    seen, todo = set(), [P]
    while todo:
        a = todo.pop()
        while lo <= a < hi and a not in seen:
            seen.add(a); w = u32(a)
            if w in (0x4E800020, 0x4E800420): break               # blr / bctr
            br = decode_branch(a, w)
            if br:
                kind, t, lk = br
                if lk:
                    if t in NR: break                                # call that never returns
                    a += 4; continue
                if kind == 'b': a = t; continue
                todo.append(t); a += 4; continue
            a += 4
    return seen
mat = {}                                                              # address built from lis + addi/ori in code
def scan_materialised():
    his = {}
    for X in want:
        lo16 = X & 0xFFFF; hi16 = X >> 16
        his[X] = ((hi16 + (1 if lo16 >= 0x8000 else 0)) & 0xFFFF, hi16, lo16)
    res = {X: [] for X in want}
    for va,end,off,fl in segs:
        if not (fl & 1): continue
        blob = d[off:off+(end-va)]
        words = struct.unpack('>%dI' % (len(blob)//4), blob[:len(blob)//4*4])
        for i, w in enumerate(words):
            if (w >> 26) == 15 and ((w >> 16) & 31) == 0:             # lis rD
                imm = w & 0xFFFF; rd_ = (w >> 21) & 31
                for X,(hadj,h,l) in his.items():
                    if imm not in (hadj, h): continue
                    for j in range(i+1, min(i+8, len(words))):
                        v = words[j]; o2 = v >> 26
                        if o2 == 14 and ((v >> 16) & 31) == rd_ and (v & 0xFFFF) == l and imm == hadj:
                            res[X].append(va + 4*i); break
                        if o2 == 24 and ((v >> 21) & 31) == rd_ and (v & 0xFFFF) == l and imm == h:
                            res[X].append(va + 4*i); break
    return res
mat = scan_materialised()
def rets_in(a, e):
    return [p for p in range(a, e, 4) if u32(p) in (0x4E800020, 0x4E800420)]
chain = {}
for t, why in NR.items():
    if t == 0x724FFC:
        chain['0x%08X' % t] = {'what': why, 'veneer_words': ['%08X' % u32(t+4*i) for i in range(7)]}
        continue
    r = row_of(t); a, e = int(r['addr'],16), int(r['end'],16)
    extra = None
    if t == 0x717050:
        r2 = row_of(0x717088); extra = {'second_row': r2['addr'], 'second_row_end': r2['end'], 'second_row_first': ['%08X %08X' % (p, u32(p)) for p in (0x717088,)], 'second_row_blr': len(rets_in(int(r2['addr'],16), int(r2['end'],16)))}
    chain['0x%08X' % t] = {'what': why, 'row': (r['addr'], r['end'], r['state'], r.get('rule')), 'blr_or_bctr_in_row': len(rets_in(a,e)),
                           'last_words': ['%08X %08X' % (p, u32(p)) for p in range(max(a,e-12), e, 4)], 'extra': extra}
for pr in result['pairs']:
    P = int(pr['parent_start'],16); C = int(pr['chunk_start'],16); CE = int(pr['chunk_end'],16); PE = int(pr['parent_end'],16)
    seen = reach(P, P, CE)
    pr['reach_parent_words_total'] = (PE-P)//4
    pr['reach_parent_words_reached'] = len([a for a in seen if a < PE])
    pr['reach_chunk_words_reached'] = sorted('0x%08X' % a for a in seen if a >= C)
    pr['reach_chunk_entry_reached'] = C in seen
    pr['reach_unreached_parent_words'] = ['%08X %08X' % (a, u32(a)) for a in range(P, PE, 4) if a not in seen]
    pr['reach_total_words'] = len(seen)
    m = re.search(r'(\d+) reachable words', [r for r in rows if r['addr'] == pr['parent_start']][0].get('job',''))
    pr['claude_reachable_words'] = int(m.group(1)) if m else None
    pr['code_materialised_address_of_chunk'] = ['0x%08X' % a for a in mat[C]]
    tgt = [x for x in pr['chunk_branch_targets'] if x['is_call']]
    pr['chunk_noreturn_callee'] = tgt[-1]['target'] if tgt else None
    pr['chunk_noreturn_callee_known'] = bool(tgt) and int(tgt[-1]['target'],16) in NR
result['noreturn_chain_evidence'] = chain
json.dump(result, open(out_path,'w',encoding='utf-8'), indent=1)
print('ok', len(result['pairs']))
