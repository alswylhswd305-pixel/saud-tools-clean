# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""hub_memory.py -- SAUD Hub fix memory: past fixes, causes, lessons and failed approaches indexed BY SYMPTOM, so a new game
(or a new agent) can ask "what do we already know about a freeze / black screen / missing geometry?" and get the source line.

Sources (read-only): TOOLS_INDEX.md and tools_index_notes.md, docs\\*.md (AGENT_HANDOFF, *_LESSONS_*, COMPLETION_STATUS, ...),
patches_*\\lessons*.md, SALEM_CLAUDE_CHAT.md, RATCHET_PROGRESS.md, every *_PROGRESS.md / ENGINEERING_JOURNAL.md found next to
the suite. Each paragraph that names a symptom keyword becomes an entry {symptoms, kind (fix / cause / lesson / failed / open /
note), text, source file:line, game ids}. The index is a cache (hub_cache\\fix_memory.json); the sources are the truth.

  python hub_memory.py --build [--games]          rebuild the index
  python hub_memory.py --ask "game freezes at loading" [--game BCES00301] [--limit 8]
  python hub_memory.py --symptoms                 the symptom list and how many entries each has
"""
import argparse, glob, json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
VER = "fixmem-1"
SYMPTOMS = {
    "freeze / hang": r"freez|froze|hang\b|hangs|hung\b|deadlock|stuck|not responding|timed out|time-?out|waitforcleared|mutex|livelock",
    "crash / null call": r"null-?call|null (function )?pointer|crash|access violation|segfault|abort\(|exception|lr=0x|sigsegv|exit code",
    "missing code / unregistered": r"not registered|missing function|unresolved|undecoded|bctr|indirect call|trampoline|unlifted|not lifted|missing piece",
    "black screen / no picture": r"black screen|nothing (is )?(drawn|render)|no draw|blank screen|0 draws|1 draw\b|does not render|not render",
    "stretched / wrong geometry": r"stretch|geometry|vertex (data|format|base)|mesh|elongat|distort|spike|base.?offset|0x1738",
    "missing walls / objects / pop-in": r"missing wall|missing object|pop-?in|\blod\b|culling|streaming|visibility|placement list|missing (tree|gate|pole)",
    "textures / colours": r"textur|bright floor|colou?red blocks|pattern|mip|swizzle|dxt|texture format",
    "water / effects": r"\bwater\b|mist|fog\b|particle|effect block|splash",
    "shaders": r"shader|fragment program|vertex program|rsx program|\bcg\b|d3d12 backend",
    "audio": r"audio|\bsound\b|cellaudio|music|crackl|atrac|at3",
    "input / pad": r"\bpad\b|controller|keyboard|input|button prompt|xinput|rumble",
    "fps / pacing": r"\bfps\b|frame ?pacing|stutter|frame ?time|vsync|interpolat|too slow|slow motion|60 ?fps|120 ?fps",
    "SPU / SPURS / jobs": r"\bspu\b|spurs|jobbss|\bwws\b|taskset|lfq|job ?list|spu program",
    "save / load / checkpoints": r"savedata|save ?data|autosave|\bsaves?\b|checkpoint|loading screen|load(s|ing)? (hang|stuck)",
    "window / display": r"minimi[sz]|fullscreen|windowed|resolution|\bhdr\b|display mode|4k|dpi",
    "build / link": r"link(er)?\b|undefined (reference|symbol)|duplicate symbol|\bmsvc\b|clang|compil|lld",
    "memory / heap": r"\bheap\b|alloc|vm_base|out of memory|oom|guest memory",
    "files / paths / VFS": r"\bvfs\b|psarc|\biso\b|file not found|path|open fail|dev_hdd0|dev_bdvd",
}
RX = {k: re.compile(v, re.I) for k, v in SYMPTOMS.items()}
KIND = [("fix", re.compile(r"\bfix(ed)?\b|\bfix =|fixed by|resolved|patched|workaround", re.I)),
        ("cause", re.compile(r"root cause|\bcause:|caused by|because|reason:", re.I)),
        ("failed", re.compile(r"failed approach|did not help|no effect|ruled out|does not work|doesn't work|not the cause|do not repeat", re.I)),
        ("lesson", re.compile(r"lesson|pitfall|never |always |rule:|careful", re.I)),
        ("open", re.compile(r"open problem|still open|unresolved|not fixed|todo|missing tool|not written", re.I))]
RX_TID = re.compile(r"\b[A-Z]{4}\d{5}\b")


def sources(hc):
    R, UR, CODEX = hc.R, hc.UR, hc.CODEX
    pats = [os.path.join(UR, "TOOLS_INDEX.md"), os.path.join(UR, "SALEM_CLAUDE_CHAT.md"), os.path.join(UR, "docs", "*.md"),
            os.path.join(UR, "tools", "tools_index_notes.md"), os.path.join(UR, "patches_*", "lessons*.md"),
            os.path.join(CODEX, "RATCHET_PROGRESS.md"), os.path.join(R, "sfauto", "*PROGRESS*.md"), os.path.join(R, "sfauto", "ENGINEERING_JOURNAL.md"),
            os.path.join(R, "sfauto", "tools", "PROGRESS.md"), os.path.join(R, "*.md"), os.path.join(UR, "*.md"), os.path.join(UR, "BCES00301", "*.md"),
            os.path.join(UR, "NPUA80480", "*.md")]
    seen, out = set(), []
    for p in pats:
        for f in sorted(glob.glob(p)):
            k = os.path.normcase(f)
            if k in seen or ".bak" in os.path.basename(f).lower() or not os.path.isfile(f):
                continue
            seen.add(k); out.append(f)
    return out


def chunks(path):
    """(first line no., heading, paragraph text) for every paragraph of >= 50 chars (tables: one row = one paragraph)."""
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    except OSError:
        return
    head, buf, start = "", [], 0

    def flush():
        if buf:
            t = " ".join(x.strip() for x in buf).strip()
            if len(t) >= 50:
                yield (start, head, t)
    for i, ln in enumerate(lines, 1):
        if ln.startswith("#"):
            yield from flush(); buf.clear(); head = ln.lstrip("# ").strip()[:120]; continue
        if not ln.strip() or ln.startswith("|") or ln.startswith("- ") or ln.startswith("* ") or re.match(r"\d+\. ", ln):
            yield from flush(); buf.clear()
            if ln.startswith("|") or ln.startswith(("- ", "* ")) or re.match(r"\d+\. ", ln):
                buf.append(ln); start = i
            continue
        if not buf:
            start = i
        buf.append(ln)
    yield from flush()


def build(hc, cache_dir, log=print):
    entries, srcs = [], sources(hc)
    for f in srcs:
        n0 = len(entries)
        for line, head, text in chunks(f):
            if text.startswith("| ---") or text.startswith("|---"):
                continue
            sy = [k for k, rx in RX.items() if rx.search(text)]
            if not sy:
                continue
            kind = next((k for k, rx in KIND if rx.search(text)), "note")
            entries.append({"symptoms": sy, "kind": kind, "text": text[:700], "heading": head, "file": f, "line": line,
                            "games": sorted(set(RX_TID.findall(text)) | set(RX_TID.findall(f)))})
        log(f"  {os.path.basename(f)}: {len(entries) - n0} entries")
    idx = {"ver": VER, "built": time.strftime("%Y-%m-%d %H:%M"), "sources": srcs, "entries": entries}
    os.makedirs(cache_dir, exist_ok=True)
    p = os.path.join(cache_dir, "fix_memory.json")
    with open(p + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(idx, fh, ensure_ascii=False)
    os.replace(p + ".tmp", p)
    return idx


def load(hc, cache_dir):
    try:
        j = json.load(open(os.path.join(cache_dir, "fix_memory.json"), encoding="utf-8"))
        if j.get("ver") == VER:
            return j
    except Exception:
        pass
    return build(hc, cache_dir, log=lambda *a: None)


def symptoms_of(query):
    return [k for k, rx in RX.items() if rx.search(query)]


def ask(query, hc, cache_dir, game="", limit=8):
    idx = load(hc, cache_dir)
    want = symptoms_of(query)
    words = [w for w in re.findall(r"[a-z0-9_]{4,}", query.lower())]
    out = []
    for e in idx["entries"]:
        s = 5 * len(set(want) & set(e["symptoms"])) + sum(1 for w in words if w in e["text"].lower())
        if game and game in e["games"]:
            s += 3
        s += {"fix": 2, "cause": 2, "failed": 1}.get(e["kind"], 0) if s else 0
        if s and e["file"].endswith("SALEM_CLAUDE_CHAT.md"):
            s -= 3                                           # chat is the least curated source: notes and lessons come first
        if s >= 5 or (not want and s >= 2):
            out.append((s, e))
    out.sort(key=lambda x: (-x[0], x[1]["file"], x[1]["line"]))
    return {"query": query, "symptoms": want, "built": idx["built"], "matches": len(out),
            "results": [{"score": s, "kind": e["kind"], "symptoms": e["symptoms"], "games": e["games"], "text": e["text"][:420],
                         "source": f"{e['file']}:{e['line']}", "heading": e["heading"]} for s, e in out[:limit]]}


def counts(hc, cache_dir):
    idx = load(hc, cache_dir)
    c = {k: 0 for k in SYMPTOMS}
    for e in idx["entries"]:
        for s in e["symptoms"]:
            c[s] += 1
    return {"built": idx["built"], "entries": len(idx["entries"]), "sources": len(idx["sources"]), "per_symptom": c}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", action="store_true"); ap.add_argument("--ask"); ap.add_argument("--game", default="")
    ap.add_argument("--limit", type=int, default=8); ap.add_argument("--symptoms", action="store_true")
    a = ap.parse_args(argv)
    import hub_core as HC
    hc = HC.cfg_paths(); cache = hc["cache"]
    class _H:  # path holder the module needs
        R, UR, CODEX = HC.R, HC.UR, HC.CODEX
    if a.build:
        idx = build(_H, cache); print(len(idx["entries"]), "entries from", len(idx["sources"]), "files"); return 0
    if a.symptoms:
        print(json.dumps(counts(_H, cache), indent=1, ensure_ascii=False)); return 0
    if a.ask:
        print(json.dumps(ask(a.ask, _H, cache, a.game, a.limit), indent=1, ensure_ascii=False)); return 0
    ap.print_help(); return 0


if __name__ == "__main__":
    sys.exit(main())
