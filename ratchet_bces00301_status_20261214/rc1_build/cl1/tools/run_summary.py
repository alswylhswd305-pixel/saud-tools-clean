"""run_summary -- one line of measured facts per finished run_cl.py run, for comparing runs side by side.

  python run_summary.py TAG [TAG ...] [--ab DIR] [--runs DIR] [--from-s 88] [--min-draws 1000] [--json]

Reads (read-only) what cl1\\run_cl.py left behind for each TAG:
  <ab>\\result_TAG.json      flips, freeze time, SPU stop, minimize events
  <ab>\\boot_TAG.log         [spu-smc] NEW site lines (interpreter hand-off sites) and the last "total hand-offs" line,
                            [saud-pieces] / [saud-jobmod-extra] / [saud-condhandoff] lines
  <runs>\\TAG\\window.csv     window-title FPS samples; "in level" = t >= --from-s and draws > --min-draws
Prints: flips, freeze, hand-off sites (all / in LS >= 0x19000, the PhysColl piece area), last power-of-two hand-off
count, piece-table counters, in-level FPS (samples, average, min, max).
It measures; it does not judge. FPS on its own says nothing about what is on screen: look at the screenshots.
Own code (Claude, 2026-12-07).
"""
import argparse, csv, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEF_AB = os.path.normpath(os.path.join(HERE, "..", "..", "ab_E_inf3"))
DEF_RUNS = os.path.normpath(os.path.join(HERE, "..", "runs"))
PIECE_AREA = 0x19000


def parse_log(text):
    sites = [(int(m.group(1)), int(m.group(2), 16)) for m in
             re.finditer(r"\[spu-smc\] NEW site #\d+ img=(-?\d+) entry=0x([0-9A-Fa-f]+)", text)]
    tot = re.findall(r"\[spu-smc\] total hand-offs (\d+)", text)
    pieces = re.findall(r"\[saud-pieces\] (ON|OFF)[^\n]*", text)
    stats = re.findall(r"\[saud-pieces\] claims=(\d+) resolved=(\d+) dropped_by_get=(\d+) bytes_differ=(\d+) rejected=(\d+) table_full=(\d+)", text)
    return {"sites": len(sites), "sites_piece_area": sum(1 for _, e in sites if e >= PIECE_AREA),
            "handoffs_last_pow2": int(tot[-1]) if tot else 0,
            "pieces": pieces[-1] if pieces else "-",
            "piece_claims_logged": len(re.findall(r"\[saud-pieces\] claim #", text)),
            "piece_stats": dict(zip(("claims", "resolved", "dropped_by_get", "bytes_differ", "rejected", "table_full"),
                                    map(int, stats[-1]))) if stats else None,
            "piece_problems": len(re.findall(r"\[saud-pieces\] (?:GET of|no free|claim of)", text)),
            "jobmod_extra": "ON" if "[saud-jobmod-extra] ON" in text else "-",
            "condhandoff": "ON" if "[saud-condhandoff]" in text and "OFF" not in "".join(re.findall(r"\[saud-condhandoff\][^\n]*", text)[:1]) else "-"}


def parse_window(rows, from_s, min_draws):
    """FPS values of the in-level samples of a window.csv (list of dict rows)."""
    out = []
    for r in rows:
        m = re.search(r"FPS: ([0-9.]+).*draws: (\d+)", r.get("foreground", "") or "")
        try:
            t = float(r.get("t", "nan"))
        except ValueError:
            continue
        if m and t >= from_s and int(m.group(2)) > min_draws:
            out.append(float(m.group(1)))
    return out


def summarize(tag, ab, runs, from_s, min_draws):
    s = {"tag": tag}
    rp, lp, wp = os.path.join(ab, "result_%s.json" % tag), os.path.join(ab, "boot_%s.log" % tag), os.path.join(runs, tag, "window.csv")
    if os.path.isfile(rp):
        with open(rp, encoding="utf-8") as f:
            r = json.load(f)
        s.update(flips=r.get("flips_last"), freeze_at_s=r.get("freeze_detected_at_s"), spu_stopped=r.get("spu_stopped"),
                 alive_at_end=r.get("alive_at_end"), minimized=len(r.get("minimized_events") or []), seconds=r.get("seconds"))
    else:
        s["missing"] = "result"
    if os.path.isfile(lp):
        with open(lp, encoding="utf-8", errors="replace") as f:
            s.update(parse_log(f.read()))
    if os.path.isfile(wp):
        with open(wp, encoding="utf-8", errors="replace", newline="") as f:
            fps = parse_window(list(csv.DictReader(f)), from_s, min_draws)
        s.update(fps_n=len(fps), fps_avg=round(sum(fps) / len(fps), 2) if fps else None,
                 fps_min=min(fps) if fps else None, fps_max=max(fps) if fps else None)
    return s


def line(s):
    ps = s.get("piece_stats")
    return ("%-8s flips=%s freeze=%s spu_stopped=%s | sites=%s (piece area %s) handoffs>=%s | pieces=%s%s | in-level FPS n=%s avg=%s min=%s max=%s"
            % (s["tag"], s.get("flips"), s.get("freeze_at_s"), s.get("spu_stopped"), s.get("sites"), s.get("sites_piece_area"),
               s.get("handoffs_last_pow2"), (s.get("pieces") or "-")[:3].strip(),
               (" claims>=%d resolved>=%d problems=%d" % (ps["claims"], ps["resolved"], s.get("piece_problems", 0))) if ps
               else (" claims_logged=%s problems=%s" % (s.get("piece_claims_logged"), s.get("piece_problems"))),
               s.get("fps_n"), s.get("fps_avg"), s.get("fps_min"), s.get("fps_max")))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("tags", nargs="+"); ap.add_argument("--ab", default=DEF_AB); ap.add_argument("--runs", default=DEF_RUNS)
    ap.add_argument("--from-s", type=float, default=88.0); ap.add_argument("--min-draws", type=int, default=1000)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    out = [summarize(t, a.ab, a.runs, a.from_s, a.min_draws) for t in a.tags]
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        for s in out:
            print(line(s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
