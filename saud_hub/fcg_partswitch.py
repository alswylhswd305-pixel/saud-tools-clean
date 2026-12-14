# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""fcg_partswitch.py -- Part Switch for the First Connection Game: switch OFF one part of the port at a time and see
what the picture does (a bisect by kill switches).

  python fcg_partswitch.py --profile partswitch_profiles/BCES00301.json --list
  python fcg_partswitch.py --profile ... --plan [--parts A,B] [--secs 105] [--at 104]     dry run: nothing is launched
  python fcg_partswitch.py --profile ... --analyse BASE_TAG PART=TAG [PART=TAG ...] [--at 104] [--no-match] [--repeat TAG2]
                                         compare runs that already exist (no game launch)
  python fcg_partswitch.py --profile ... --run [--parts A,B]                               live: takes GAME_LOCK, runs the
                                         harness once with everything on and once per part switched off, then compares

A "part" is a kill switch that already exists in the exe (an environment variable read by the runtime or by a
title-only side-build file). The profile lists only switches found in the sources, each with the file and line.
Every result folder gets results.json, thumbnails and an annotated PNG (red boxes on the areas that changed,
English + Arabic labels). Images need Pillow (already on the PC); the rest is the Python standard library.

Safety: a live run refuses to start when GAME_LOCK.txt is not "free ..." or a game process (name prefix from the profile,
e.g. SAUD_PS3_) is running. It backs up the lock file before writing it, releases it in a finally block, and appends a
note (after a backup copy) to the coordination chat file. It never deletes or overwrites earlier runs: a tag whose
result file exists is refused.
"""
import argparse, datetime, glob, json, os, re, shutil, subprocess, sys, threading, time, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PROFILE = os.path.join(HERE, "partswitch_profiles", "BCES00301.json")
DEFAULT_RESULTS = os.path.join(HERE, "partswitch_results")


# ---------------------------------------------------------------------------------------------- Arabic text for PIL
# Pillow without libraqm draws Arabic letters unjoined and left-to-right. This small shaper picks the joined
# presentation forms (Unicode FE70-FEFF) and reverses the Arabic runs, which is enough for short labels.
_AR = {  # letter: (isolated, final, initial, medial); 2 forms = does not join to the next letter
    "\u0621": (0xFE80,), "\u0622": (0xFE81, 0xFE82), "\u0623": (0xFE83, 0xFE84), "\u0624": (0xFE85, 0xFE86),
    "\u0625": (0xFE87, 0xFE88), "\u0626": (0xFE89, 0xFE8A, 0xFE8B, 0xFE8C), "\u0627": (0xFE8D, 0xFE8E),
    "\u0628": (0xFE8F, 0xFE90, 0xFE91, 0xFE92), "\u0629": (0xFE93, 0xFE94), "\u062A": (0xFE95, 0xFE96, 0xFE97, 0xFE98),
    "\u062B": (0xFE99, 0xFE9A, 0xFE9B, 0xFE9C), "\u062C": (0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0),
    "\u062D": (0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4), "\u062E": (0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8), "\u062F": (0xFEA9, 0xFEAA),
    "\u0630": (0xFEAB, 0xFEAC), "\u0631": (0xFEAD, 0xFEAE), "\u0632": (0xFEAF, 0xFEB0),
    "\u0633": (0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4), "\u0634": (0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8),
    "\u0635": (0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC), "\u0636": (0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0),
    "\u0637": (0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4), "\u0638": (0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8),
    "\u0639": (0xFEC9, 0xFECA, 0xFECB, 0xFECC), "\u063A": (0xFECD, 0xFECE, 0xFECF, 0xFED0),
    "\u0641": (0xFED1, 0xFED2, 0xFED3, 0xFED4), "\u0642": (0xFED5, 0xFED6, 0xFED7, 0xFED8),
    "\u0643": (0xFED9, 0xFEDA, 0xFEDB, 0xFEDC), "\u0644": (0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0),
    "\u0645": (0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4), "\u0646": (0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8),
    "\u0647": (0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC), "\u0648": (0xFEED, 0xFEEE), "\u0649": (0xFEEF, 0xFEF0),
    "\u064A": (0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4),
}
_LAMALEF = {"\u0622": (0xFEF5, 0xFEF6), "\u0623": (0xFEF7, 0xFEF8), "\u0625": (0xFEF9, 0xFEFA), "\u0627": (0xFEFB, 0xFEFC)}
_HARAKAT = set(chr(c) for c in range(0x064B, 0x0653))


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def _is_ar(ch):
    return "\u0600" <= ch <= "\u06FF" or "\uFE70" <= ch <= "\uFEFF"


def shape_arabic(text):
    """Logical-order text -> visual-order text with joined letter forms (for Pillow's basic layout)."""
    s = "".join(ch for ch in text if ch not in _HARAKAT)
    out, i, n = [], 0, len(s)
    joins_next = lambda ch: ch in _AR and len(_AR[ch]) == 4
    while i < n:
        ch = s[i]
        if ch not in _AR:
            out.append(ch); i += 1; continue
        prev = s[i - 1] if i > 0 else ""
        from_prev = joins_next(prev)
        if i > 0 and out and out[-1] in ("\uFEF5", "\uFEF6", "\uFEF7", "\uFEF8", "\uFEF9", "\uFEFA", "\uFEFB", "\uFEFC"):
            from_prev = False                                   # a lam-alef never joins to the next letter
        if ch == "\u0644" and i + 1 < n and s[i + 1] in _LAMALEF:
            out.append(chr(_LAMALEF[s[i + 1]][1 if from_prev else 0])); i += 2; continue
        nxt = s[i + 1] if i + 1 < n else ""
        to_next = joins_next(ch) and nxt in _AR
        f = _AR[ch]
        if len(f) == 1:
            out.append(chr(f[0]))
        elif from_prev and to_next:
            out.append(chr(f[3]))
        elif from_prev:
            out.append(chr(f[1]))
        elif to_next:
            out.append(chr(f[2]))
        else:
            out.append(chr(f[0]))
        i += 1
    shaped = "".join(out)
    # right-to-left: reverse the order of runs; Arabic runs reversed letter by letter, other runs (digits, Latin) kept
    runs = re.findall(r"[\u0600-\u06FF\uFE70-\uFEFF]+(?:\s+[\u0600-\u06FF\uFE70-\uFEFF]+)*|[^\u0600-\u06FF\uFE70-\uFEFF]+", shaped)
    vis = [r[::-1] if _is_ar(r[0]) else r for r in runs]
    if any(_is_ar(c) for c in shaped):
        vis = vis[::-1]
        vis = [v.strip() if not _is_ar(v[0]) else v for v in vis]
        return " ".join(v for v in vis if v)
    return shaped


FONT_CANDIDATES = [r"C:\Windows\Fonts\tahoma.ttf", r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\segoeui.ttf",
                   "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]


def _font(size):
    from PIL import ImageFont
    for p in FONT_CANDIDATES:
        if os.path.isfile(p):
            try:
                return ImageFont.truetype(p, size, layout_engine=ImageFont.Layout.BASIC)
            except Exception:
                pass
    return ImageFont.load_default()


# ---------------------------------------------------------------------------------------------- profile
def load_profile(path=None):
    path = path or DEFAULT_PROFILE
    with open(path, encoding="utf-8") as f:
        p = json.load(f)
    p["_path"] = os.path.abspath(path)
    ids = [x["id"] for x in p.get("parts", [])]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate part id in profile")
    for x in p.get("parts", []):
        if not x.get("env") or not isinstance(x["env"], dict):
            raise ValueError("part %s has no env switch" % x.get("id"))
    return p


def part_by_id(profile, pid):
    for x in profile.get("parts", []):
        if x["id"] == pid:
            return x
    raise KeyError("no part %r in the profile" % pid)


def _stamp():
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def plan(profile, parts=None, secs=None, at=None, prefix=None):
    """Dry run: the list of harness runs a bisect would make. Launches nothing."""
    h = profile.get("harness") or {}                    # hub gap 3: a profile may have no harness (switch list only)
    secs = int(secs or h.get("secs", 105)); at = float(at if at is not None else profile.get("shot_at_s", 104))
    if parts is None:
        parts = [x["id"] for x in profile["parts"] if x.get("default", True)]
    prefix = prefix or ("ps" + datetime.datetime.now().strftime("%m%d%H%M"))
    runs = [{"tag": prefix + "_base", "part": None, "env": {}}]
    if profile.get("repeat_baseline", True):
        runs.append({"tag": prefix + "_base2", "part": None, "env": {}, "repeat": True})
    for pid in parts:
        x = part_by_id(profile, pid)
        runs.append({"tag": "%s_%s" % (prefix, pid.lower()), "part": pid, "env": dict(x["env"])})
    py = h.get("python", "python")
    for r in runs:
        r["cmd"] = [py, h.get("script", ""), r["tag"], str(secs)] + ["%s=%s" % kv for kv in r["env"].items()]
        r["harness_env"] = dict(h.get("env", {}))
        r["result_file"] = os.path.join(profile.get("results_root", ""), h.get("result_pattern", "result_{tag}.json").format(tag=r["tag"]))
        r["exists"] = bool(profile.get("results_root")) and os.path.isfile(r["result_file"])
    warn = [r["tag"] + ": result exists, would be refused" for r in runs if r["exists"]]
    if not h.get("script"):
        warn.insert(0, "no harness script in this profile: plan only, live runs are refused (%s)" % h.get("why", "no reason given"))
    return {"secs": secs, "at": at, "runs": runs, "est_minutes": round(len(runs) * (secs + 25) / 60.0, 1),
            "exe": h.get("exe", ""), "warnings": warn}


# ---------------------------------------------------------------------------------------------- safety
def list_processes():
    if os.name != "nt":
        return []
    try:
        r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=30,
                           creationflags=0x08000000)
        return [ln.split('","')[0].strip('"') for ln in r.stdout.splitlines() if ln.startswith('"')]
    except Exception:
        return None


def safety(profile, procs=None):
    """Can a live run start now? Returns {"ok": bool, "reasons": [...], "lock": text, "game_procs": [...]}."""
    reasons = []
    lock = profile.get("lock_file")
    text = ""
    if lock:
        try:
            text = _read(lock).strip()
        except FileNotFoundError:
            text = ""; reasons.append("lock file not found: " + lock)
        if text and not text.lower().startswith("free"):
            reasons.append("GAME_LOCK is taken: " + text.splitlines()[0][:200])
    procs = list_processes() if procs is None else procs
    pre = profile.get("process_prefix", "SAUD_PS3_")
    game = [] if procs is None else [p for p in procs if p.upper().startswith(pre.upper())]
    if procs is None:
        reasons.append("could not list processes (tasklist failed)")
    if game:
        reasons.append("a game process is running: " + ", ".join(sorted(set(game))))
    h = profile.get("harness") or {}
    exe = h.get("exe")
    if exe and not os.path.isfile(exe):
        reasons.append("exe not found: " + exe)
    scr = h.get("script")
    if not scr:                                         # hub gap 3: never guess a launcher for a game without a harness
        reasons.append("no harness script in the profile: live runs are off for this game (%s)" % h.get("why", "no reason given"))
    elif not os.path.isfile(scr):
        reasons.append("harness not found: " + scr)
    return {"ok": not reasons, "reasons": reasons, "lock": text[:300], "game_procs": game}


def _backup(path, why):
    if os.path.isfile(path):
        dst = "%s.bak_%s_%s" % (path, datetime.datetime.now().strftime("%Y%m%d_%H%M"), why)
        k = 1
        while os.path.exists(dst):
            k += 1; dst = "%s.bak_%s_%s_%d" % (path, datetime.datetime.now().strftime("%Y%m%d_%H%M"), why, k)
        shutil.copy2(path, dst)
        return dst
    return None


def take_lock(profile, what, who="Salem"):
    lock = profile["lock_file"]
    cur = _read(lock).strip() if os.path.isfile(lock) else ""
    if cur and not cur.lower().startswith("free"):
        raise RuntimeError("GAME_LOCK is taken: " + cur[:200])
    _backup(lock, "pre_salem_partswitch")
    line = "%s %s (Asia/Kuwait) %s" % (who, datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), what)
    with open(lock, "w", encoding="utf-8") as f:
        f.write(line + "\n")
    if _read(lock).strip() != line:        # someone wrote at the same moment
        raise RuntimeError("GAME_LOCK changed while taking it")
    return line


def release_lock(profile, mine, why, who="Salem"):
    lock = profile["lock_file"]
    cur = _read(lock).strip() if os.path.isfile(lock) else ""
    if cur != mine:
        return False                                               # not ours any more: leave it alone
    _backup(lock, "pre_salem_partswitch_release")
    with open(lock, "w", encoding="utf-8") as f:
        f.write("free %s (released by %s after %s; no game process left running)\n"
                % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), who, why))
    return True


def chat_note(profile, title, lines):
    chat = profile.get("chat_file")
    if not chat or not os.path.isfile(chat):
        return None
    _backup(chat, "pre_salem_partswitch")
    with open(chat, "a", encoding="utf-8") as f:
        f.write("\n\n## Salem - %s (Asia/Kuwait) - %s\n" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), title))
        for ln in lines:
            f.write("- " + ln + "\n")
    return chat


# ---------------------------------------------------------------------------------------------- runs and shots
def run_shots(profile, tag):
    """[(t_seconds, path)] of one run: from result_<tag>.json, else from <tag>_shots/*.png."""
    root = profile["results_root"]; h = profile.get("harness", {})
    rf = os.path.join(root, h.get("result_pattern", "result_{tag}.json").format(tag=tag))
    out = []
    if os.path.isfile(rf):
        try:
            res = json.load(open(rf, encoding="utf-8"))
            for s in res.get("shots", []):
                p = s.get("path", "")
                if not os.path.isfile(p):                          # result written on another machine/folder
                    p = os.path.join(root, tag + "_shots", os.path.basename(p))
                if os.path.isfile(p):
                    out.append((float(s.get("t", 0)), p))
        except ValueError:
            pass
    if not out:
        d = os.path.join(root, h.get("shots_pattern", "{tag}_shots").format(tag=tag))
        files = sorted(glob.glob(os.path.join(d, "*_client.png"))) or sorted(glob.glob(os.path.join(d, "*.png")))
        for p in files:
            m = re.search(r"_(\d+)s(?:_client)?\.png$", p)
            if m:
                out.append((float(m.group(1)), p))
    out.sort()
    return out


def run_meta(profile, tag):
    rf = os.path.join(profile["results_root"], profile.get("harness", {}).get("result_pattern", "result_{tag}.json").format(tag=tag))
    try:
        r = json.load(open(rf, encoding="utf-8"))
    except Exception:
        return {"tag": tag, "found": False}
    return {"tag": tag, "found": True, "exe": os.path.basename(r.get("exe", "")), "extra_env": r.get("extra_env", {}),
            "seconds": r.get("seconds"), "alive_at_end": r.get("alive_at_end"), "freeze_detected_at_s": r.get("freeze_detected_at_s"),
            "flips_last": r.get("flips_last"), "max_draws": r.get("max_draws")}


def nearest(shots, at):
    if not shots:
        return None
    return min(shots, key=lambda s: (abs(s[0] - at), -s[0]))


# ---------------------------------------------------------------------------------------------- image difference
def _load(path, size):
    from PIL import Image
    im = Image.open(path).convert("RGB")
    return im.resize(size, Image.BILINEAR) if size else im


def _masked(im, masks):
    if not masks:
        return im
    from PIL import ImageDraw
    im = im.copy(); d = ImageDraw.Draw(im); W, H = im.size
    for (x0, y0, x1, y1) in masks:
        d.rectangle([x0 * W, y0 * H, x1 * W, y1 * H], fill=(0, 0, 0))
    return im


def image_diff(a, b, size=(320, 180), grid=(16, 9), masks=None, area=None, thr=24, cell_thr=18.0):
    """Difference of two screenshots. a/b: paths or PIL images. masks: [(x0,y0,x1,y1)] fractions left out (FPS overlay).
    area: optional (x0,y0,x1,y1) fraction box = the bad area; its own numbers are reported too.
    Returns mean_abs (0..255), changed_pct (pixels whose grey difference > thr), hot cells and merged boxes (fractions)."""
    from PIL import ImageChops, ImageStat
    A = _masked(_load(a, size) if isinstance(a, str) else a.convert("RGB").resize(size), masks)
    B = _masked(_load(b, size) if isinstance(b, str) else b.convert("RGB").resize(size), masks)
    D = ImageChops.difference(A, B).convert("L")
    W, H = D.size
    mean = ImageStat.Stat(D).mean[0]
    hist = D.histogram(); changed = sum(hist[thr + 1:]) * 100.0 / (W * H)
    gx, gy = grid; cw, ch = W / gx, H / gy
    hot = []
    cells = [[0.0] * gx for _ in range(gy)]
    for j in range(gy):
        for i in range(gx):
            box = (int(i * cw), int(j * ch), int((i + 1) * cw), int((j + 1) * ch))
            v = ImageStat.Stat(D.crop(box)).mean[0]
            cells[j][i] = v
            if v > cell_thr:
                hot.append((i, j))
    # merge 4-connected hot cells into boxes
    seen, boxes = set(), []
    hs = set(hot)
    for c in hot:
        if c in seen:
            continue
        stack = [c]; seen.add(c); comp = []
        while stack:
            i, j = stack.pop(); comp.append((i, j))
            for n in ((i + 1, j), (i - 1, j), (i, j + 1), (i, j - 1)):
                if n in hs and n not in seen:
                    seen.add(n); stack.append(n)
        xs = [i for i, _ in comp]; ys = [j for _, j in comp]
        score = sum(cells[j][i] for i, j in comp) / len(comp)
        boxes.append({"box": [round(min(xs) / gx, 4), round(min(ys) / gy, 4), round((max(xs) + 1) / gx, 4), round((max(ys) + 1) / gy, 4)],
                      "cells": len(comp), "mean": round(score, 1)})
    boxes.sort(key=lambda b: -b["cells"] * b["mean"])
    res = {"mean_abs": round(mean, 2), "changed_pct": round(changed, 2), "hot_cells": len(hot), "boxes": boxes[:12]}
    if area:
        x0, y0, x1, y1 = area
        sub = D.crop((int(x0 * W), int(y0 * H), max(int(x0 * W) + 1, int(x1 * W)), max(int(y0 * H) + 1, int(y1 * H))))
        sh = sub.histogram(); n = max(1, sub.size[0] * sub.size[1])
        res["area_mean_abs"] = round(ImageStat.Stat(sub).mean[0], 2)
        res["area_changed_pct"] = round(sum(sh[thr + 1:]) * 100.0 / n, 2)
    return res


def best_match(candidates, target, size=(160, 90), masks=None, min_t=None):
    """The shot in candidates [(t, path)] that looks most like target (path). Used to line up a slower run with
    the baseline (a run with a part switched off may reach the same scene later)."""
    best = None
    for t, p in candidates:
        if min_t is not None and t < min_t:
            continue
        try:
            d = image_diff(target, p, size=size, grid=(4, 3), masks=masks)["mean_abs"]
        except Exception:
            continue
        if best is None or d < best[2]:
            best = (t, p, d)
    return best


def verdict(dbase, dref_part=None, dref_base=None, area=False, noise=None):
    key = "area_changed_pct" if area and "area_changed_pct" in dbase else "changed_pct"
    c = dbase[key]
    v = "no visible change" if c < 2 else ("small change" if c < 10 else ("clear change" if c < 35 else "big change"))
    if noise is not None and key in noise and c <= noise[key] * 1.2 + 2:
        v = "within run-to-run noise"
    ar = {"no visible change": "The picture did not change", "small change": "Small change", "clear change": "Clear change",
          "big change": "Big change", "within run-to-run noise": "Same as the normal difference between runs"}[v]
    out = {"change": v, "change_ar": ar, "metric": key, "value": c}
    if noise is not None and key in noise:
        out["noise"] = noise[key]; out["above_noise"] = round(c - noise[key], 2)
    if dref_part is not None and dref_base is not None:
        k = "area_mean_abs" if area and "area_mean_abs" in dref_part else "mean_abs"
        delta = round(dref_base[k] - dref_part[k], 2)
        out["closer_to_reference_by"] = delta     # > 0: switching this part off moved the picture toward the reference
    return out


# ---------------------------------------------------------------------------------------------- pictures
def _thumb(path, out, w=360):
    from PIL import Image
    im = Image.open(path).convert("RGB"); h = int(im.size[1] * w / im.size[0])
    im.resize((w, h), Image.BILINEAR).save(out)
    return out


def annotate(base_path, part_path, d, out, en, ar, ref_path=None, area=None, w=560):
    """Side by side: baseline | part off (| reference); red boxes on the areas that changed, labels: English title + English detail line."""
    from PIL import Image, ImageDraw
    paths = [base_path, part_path] + ([ref_path] if ref_path else [])
    heads = [("baseline (all parts on)", "Baseline: all parts on"), (en, ar)] + (
        [("reference (RPCS3)", "Reference: RPCS3")] if ref_path else [])
    ims = []
    for p in paths:
        im = Image.open(p).convert("RGB"); h = int(im.size[1] * w / im.size[0]); ims.append(im.resize((w, h), Image.BILINEAR))
    H = max(i.size[1] for i in ims); top = 58; foot = 40
    canvas = Image.new("RGB", (w * len(ims) + 10 * (len(ims) - 1), H + top + foot), (13, 17, 23))
    dr = ImageDraw.Draw(canvas); f1 = _font(16); f2 = _font(15)
    for k, im in enumerate(ims):
        x = k * (w + 10)
        canvas.paste(im, (x, top))
        dr.text((x + 6, 6), heads[k][0], fill=(230, 237, 243), font=f1)
        sa = shape_arabic(heads[k][1])
        try:
            tw = dr.textlength(sa, font=f2)
        except Exception:
            tw = 8 * len(sa)
        dr.text((x + w - 6 - tw, 30), sa, fill=(230, 237, 243), font=f2)
        if k == 1:
            ih = im.size[1]
            for n, b in enumerate(d.get("boxes", [])[:8]):
                x0, y0, x1, y1 = b["box"]
                dr.rectangle([x + x0 * w, top + y0 * ih, x + x1 * w - 1, top + y1 * ih - 1], outline=(248, 81, 73), width=3)
                dr.text((x + x0 * w + 4, top + y0 * ih + 2), "#%d" % (n + 1), fill=(248, 81, 73), font=f2)
        if area:
            ih = im.size[1]; x0, y0, x1, y1 = area
            dr.rectangle([x + x0 * w, top + y0 * ih, x + x1 * w - 1, top + y1 * ih - 1], outline=(227, 179, 65), width=2)
    line_en = "changed vs baseline: %.1f%% of pixels, mean %.1f  (red = changed area, yellow = bad area)" % (d["changed_pct"], d["mean_abs"])
    dr.text((6, H + top + 4), line_en, fill=(201, 209, 217), font=f2)
    la = "Red = the area that changed when the part was switched off"
    try:
        tw = dr.textlength(la, font=f2)
    except Exception:
        tw = 8 * len(la)
    dr.text((canvas.size[0] - 6 - tw, H + top + 21), la, fill=(201, 209, 217), font=f2)
    canvas.save(out)
    return out


# ---------------------------------------------------------------------------------------------- analysis
def analyse(profile, baseline, runs, at=None, match=True, reference=None, area=None, out_dir=None, label=None, log=print,
            baseline_repeat=None):
    """baseline: tag of the all-on run. runs: {part_id_or_label: tag}. baseline_repeat: a second all-on run; its
    difference to the baseline is the run-to-run noise (camera, timing), so a part only counts when it changes more.
    Writes results.json + pictures; returns the dict."""
    at = float(at if at is not None else profile.get("shot_at_s", 104))
    masks = profile.get("masks", [])
    area = area or profile.get("bad_area")
    out_dir = out_dir or os.path.join(profile.get("results_dir") or DEFAULT_RESULTS,
                                      _stamp() + "_" + re.sub(r"[^A-Za-z0-9_]+", "_", label or baseline)[:40])
    os.makedirs(out_dir, exist_ok=True)
    bshots = run_shots(profile, baseline)
    b = nearest(bshots, at)
    if not b:
        raise RuntimeError("no screenshots for baseline run %s" % baseline)
    ref = reference if reference is not None else profile.get("reference_image")
    if ref and not os.path.isfile(ref):
        ref = None
    ref_auto = None
    if not ref and profile.get("reference_dir") and os.path.isdir(profile["reference_dir"]):
        cands = [(0.0, p) for p in sorted(glob.glob(os.path.join(profile["reference_dir"], "*.png")) +
                                          glob.glob(os.path.join(profile["reference_dir"], "*.jpg")))]
        bm = best_match(cands, b[1], masks=masks)
        if bm:
            ref = bm[1]; ref_auto = round(bm[2], 2)
    res = {"tool": "fcg_partswitch", "profile": profile.get("title_id"), "made": datetime.datetime.now().isoformat(timespec="seconds"),
           "timezone": "Asia/Kuwait (PC clock)", "at_s": at, "match": bool(match), "masks": masks, "bad_area": area,
           "baseline": {"tag": baseline, "t": b[0], "shot": b[1], "meta": run_meta(profile, baseline),
                        "thumb": os.path.basename(_thumb(b[1], os.path.join(out_dir, "thumb_baseline.png")))},
           "reference": None, "noise": None, "parts": [], "out_dir": out_dir}
    noise = None
    if baseline_repeat:
        rs = run_shots(profile, baseline_repeat)
        if rs:
            s2 = nearest(rs, at)
            if match:
                bm2 = best_match(rs, b[1], masks=masks)
                if bm2: s2 = (bm2[0], bm2[1])
            noise = image_diff(b[1], s2[1], masks=masks, area=area)
            res["noise"] = {"tag": baseline_repeat, "t": s2[0], "shot": s2[1], "vs_baseline": noise,
                            "thumb": os.path.basename(_thumb(s2[1], os.path.join(out_dir, "thumb_baseline_repeat.png")))}
            log("run-to-run noise (%s vs %s): %.1f%% changed" % (baseline_repeat, baseline, noise["changed_pct"]))
        else:
            res["noise"] = {"tag": baseline_repeat, "error": "no screenshots"}
    dref_base = None
    if ref:
        dref_base = image_diff(b[1], ref, masks=masks, area=area)
        res["reference"] = {"shot": ref, "auto_picked_mean_abs": ref_auto, "baseline_vs_reference": dref_base,
                            "thumb": os.path.basename(_thumb(ref, os.path.join(out_dir, "thumb_reference.png"))),
                            "note": "auto-picked as the closest-looking frame; check by eye that it is the same scene" if ref_auto is not None else ""}
    for key, tag in runs.items():
        try:
            x = part_by_id(profile, key)
        except KeyError:
            x = {"id": key, "name": key, "env": {}}
        shots = run_shots(profile, tag)
        row = {"part": key, "name": x.get("name", key), "name_ar": x.get("name_ar", ""), "env": x.get("env", {}), "tag": tag,
               "meta": run_meta(profile, tag)}
        if not shots:
            row["error"] = "no screenshots for run " + tag
            res["parts"].append(row); continue
        s = nearest(shots, at)
        row["t_same_time"] = s[0]
        if match:
            bm = best_match(shots, b[1], masks=masks)
            if bm and bm[0] != s[0]:
                row["matched_from"] = s[0]; s = (bm[0], bm[1])
            row["match_mean_abs"] = round(bm[2], 2) if bm else None
        row["t"] = s[0]; row["shot"] = s[1]
        d = image_diff(b[1], s[1], masks=masks, area=area)
        row["vs_baseline"] = d
        dref = image_diff(s[1], ref, masks=masks, area=area) if ref else None
        row["vs_reference"] = dref
        row["verdict"] = verdict(d, dref, dref_base, area=bool(area), noise=noise)
        safe = re.sub(r"[^A-Za-z0-9_]+", "_", key)
        row["thumb"] = os.path.basename(_thumb(s[1], os.path.join(out_dir, "thumb_%s.png" % safe)))
        en = "%s OFF (%s) t=%ds" % (key, " ".join("%s=%s" % kv for kv in x.get("env", {}).items()) or tag, int(s[0]))
        ar = "Part switched off: " + (x.get("name_ar") or key)
        row["annotated"] = os.path.basename(annotate(b[1], s[1], d, os.path.join(out_dir, "annot_%s.png" % safe), en, ar,
                                                     ref_path=ref, area=area))
        res["parts"].append(row)
        log("part %s (%s): changed %.1f%% vs baseline" % (key, tag, d["changed_pct"]))
    ok = [r for r in res["parts"] if "vs_baseline" in r]
    keyf = (lambda r: r["vs_baseline"].get("area_changed_pct", r["vs_baseline"]["changed_pct"])) if area else (lambda r: r["vs_baseline"]["changed_pct"])
    res["ranking"] = [r["part"] for r in sorted(ok, key=keyf, reverse=True)]
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    with open(os.path.join(out_dir, "annotations.txt"), "w", encoding="utf-8") as f:
        f.write("Part Switch results %s (baseline %s, at %.0f s)\n" % (res["made"], baseline, at))
        for r in res["parts"]:
            if "vs_baseline" in r:
                f.write("%s | run %s t=%ss | changed %.2f%% mean %.2f | %s / %s | red boxes: %s\n" % (
                    r["part"], r["tag"], int(r["t"]), r["vs_baseline"]["changed_pct"], r["vs_baseline"]["mean_abs"],
                    r["verdict"]["change"], r["verdict"]["change_ar"], [b_["box"] for b_ in r["vs_baseline"]["boxes"][:8]]))
            else:
                f.write("%s | %s\n" % (r["part"], r.get("error")))
    return res


# ---------------------------------------------------------------------------------------------- live bisect
def run_bisect(profile, parts=None, secs=None, at=None, log=print, procs=None, stop=None, popen=subprocess.run):
    """Takes the lock, runs the harness once with all parts on and once per part off, releases the lock, analyses."""
    pl = plan(profile, parts, secs, at)
    for r in pl["runs"]:
        if r["exists"]:
            raise RuntimeError("refusing to overwrite an earlier run: " + r["result_file"])
    sf = safety(profile, procs=procs)
    if not sf["ok"]:
        raise RuntimeError("live run refused: " + "; ".join(sf["reasons"]))
    what = "%s Part Switch bisect on %s (%d runs: %s; harness %s)" % (
        profile.get("title_id", ""), os.path.basename(profile["harness"].get("exe", "")), len(pl["runs"]),
        ", ".join(r["part"] or "base" for r in pl["runs"]), os.path.basename(profile["harness"]["script"]))
    mine = take_lock(profile, what)
    log("lock taken: " + mine)
    done, err, res = [], None, None
    try:
        for r in pl["runs"]:
            if stop is not None and stop.is_set():
                log("stopped by the user"); break
            env = dict(os.environ); env.update(r["harness_env"])
            log("run %s: %s" % (r["tag"], " ".join(r["cmd"][2:])))
            t0 = time.time()
            p = popen(r["cmd"], cwd=os.path.dirname(profile["harness"]["script"]), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                      timeout=pl["secs"] + 240)
            r["exit"] = p.returncode; r["elapsed_s"] = round(time.time() - t0, 1)
            done.append(r)
            if not os.path.isfile(r["result_file"]):
                log("run %s wrote no result file (exit %s)" % (r["tag"], p.returncode))
    except Exception as e:
        err = e; log("run failed: %r" % (e,))
    finally:
        rel = release_lock(profile, mine, "Part Switch bisect")
        log("lock released" if rel else "lock was changed by someone else; left as it is")
    base = next((r for r in done if r["part"] is None and not r.get("repeat") and os.path.isfile(r["result_file"])), None)
    rep = next((r for r in done if r.get("repeat") and os.path.isfile(r["result_file"])), None)
    if base:
        res = analyse(profile, base["tag"], {r["part"]: r["tag"] for r in done if r["part"] and os.path.isfile(r["result_file"])},
                      at=pl["at"], label="live_" + base["tag"], log=log, baseline_repeat=rep and rep["tag"])
        res["live_runs"] = [{k: r.get(k) for k in ("tag", "part", "env", "exit", "elapsed_s")} for r in done]
        json.dump(res, open(os.path.join(res["out_dir"], "results.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    lines = ["Lock is free again (taken for: %s)." % what,
             "Runs: " + ", ".join("%s exit=%s" % (r["tag"], r.get("exit")) for r in done)]
    if res:
        lines.append("Change vs baseline at %.0f s: " % pl["at"] + "; ".join(
            "%s %.1f%%" % (r["part"], r["vs_baseline"]["changed_pct"]) for r in res["parts"] if "vs_baseline" in r))
        lines.append("Results: " + res["out_dir"])
    if err:
        lines.append("Error: %r" % (err,))
    chat_note(profile, "Part Switch bisect, lock released", lines)
    if err and not res:
        raise err
    return res


# ---------------------------------------------------------------------------------------------- background jobs (app)
class Controller:
    """What fcg_app.pyw uses: one background job at a time, status polled by the window."""

    def __init__(self, profile_path=None, log=print):
        self.profile_path = profile_path or DEFAULT_PROFILE
        self.log_fn = log
        self.lock = threading.Lock()
        self.job = {"state": "idle", "kind": "", "log": [], "result": None, "error": ""}
        self.stop = threading.Event()

    def profile(self):
        return load_profile(self.profile_path)

    def info(self, procs=None):
        p = self.profile()
        known = {k: dict(v, meta=run_meta(p, v.get("tag", ""))) for k, v in p.get("known_runs", {}).items()}
        return {"profile": {k: v for k, v in p.items() if not k.startswith("_")}, "profile_path": p["_path"],
                "safety": safety(p, procs=procs), "known_runs": known, "history": self.history()}

    def history(self):
        try:
            p = self.profile(); d = p.get("results_dir") or DEFAULT_RESULTS
        except Exception:
            d = DEFAULT_RESULTS
        out = []
        for rf in sorted(glob.glob(os.path.join(d, "*", "results.json")), reverse=True)[:30]:
            try:
                r = json.load(open(rf, encoding="utf-8"))
                out.append({"dir": os.path.basename(os.path.dirname(rf)), "baseline": r["baseline"]["tag"],
                            "parts": [x["part"] for x in r["parts"]], "made": r.get("made")})
            except Exception:
                pass
        return out

    def result(self, name):
        p = self.profile(); d = p.get("results_dir") or DEFAULT_RESULTS
        if not re.match(r"^[A-Za-z0-9_\-]+$", name or ""):
            raise ValueError("bad result name")
        return json.load(open(os.path.join(d, name, "results.json"), encoding="utf-8"))

    def file_path(self, name, fn):
        """Only pictures inside a result folder can be served."""
        p = self.profile(); d = os.path.abspath(p.get("results_dir") or DEFAULT_RESULTS)
        if not re.match(r"^[A-Za-z0-9_\-]+$", name or "") or not re.match(r"^[A-Za-z0-9_\-]+\.png$", fn or ""):
            raise ValueError("bad file name")
        path = os.path.abspath(os.path.join(d, name, fn))
        if not path.startswith(d + os.sep) or not os.path.isfile(path):
            raise KeyError("no such picture")
        return path

    def status(self):
        with self.lock:
            j = dict(self.job); j["log"] = list(j["log"][-200:])
        return j

    def _log(self, s):
        line = time.strftime("%H:%M:%S ") + str(s)
        with self.lock:
            self.job["log"].append(line)
        try:
            self.log_fn("[partswitch]", s)
        except Exception:
            pass

    def start(self, kind, fn):
        with self.lock:
            if self.job["state"] == "running":
                raise RuntimeError("a Part Switch job is already running")
            self.job = {"state": "running", "kind": kind, "log": [], "result": None, "error": "", "started": time.time()}
        self.stop.clear()

        def body():
            try:
                r = fn()
                with self.lock:
                    self.job["result"] = r; self.job["state"] = "done"
            except Exception as e:
                with self.lock:
                    self.job["error"] = "%s: %s" % (e.__class__.__name__, e); self.job["state"] = "failed"
                    self.job["log"].append(traceback.format_exc()[-1500:])
        threading.Thread(target=body, daemon=True).start()
        return {"ok": True}

    def start_analyse(self, body):
        p = self.profile()
        runs = {k: v for k, v in (body.get("runs") or {}).items() if v}
        if not body.get("baseline") or not runs:
            raise ValueError("give a baseline tag and at least one part run")
        return self.start("analyse", lambda: analyse(p, body["baseline"], runs, at=body.get("at"), match=body.get("match", True),
                                                     area=body.get("area"), label=body.get("label"), log=self._log,
                                                     baseline_repeat=body.get("baseline_repeat") or None))

    def start_run(self, body, procs=None, popen=subprocess.run):
        p = self.profile()
        sf = safety(p, procs=procs)
        if not sf["ok"]:
            raise RuntimeError("live run refused: " + "; ".join(sf["reasons"]))
        return self.start("live", lambda: run_bisect(p, body.get("parts"), body.get("secs"), body.get("at"), log=self._log,
                                                     procs=procs, stop=self.stop, popen=popen))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default=DEFAULT_PROFILE)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--analyse", nargs="+", metavar="BASE PART=TAG")
    ap.add_argument("--parts"); ap.add_argument("--secs", type=int); ap.add_argument("--at", type=float)
    ap.add_argument("--no-match", action="store_true")
    ap.add_argument("--repeat", help="tag of a second all-on run (measures run-to-run noise)")
    # [water-boundary] Water Boundary Mode (fcg_waterboundary.py): two spots at one checkpoint, A -> B -> A
    ap.add_argument("--water", choices=["learn", "plan", "run", "report"],
                    help="Water Boundary Mode: learn (find position + water flag), plan, run (A -> B -> A), report DIR")
    ap.add_argument("--switch", help="[water] id of the ONE water-related switch for run B")
    ap.add_argument("--water-tag", help="[water] run tag for --water learn")
    ap.add_argument("--water-dir", help="[water] result folder for --water report")
    a = ap.parse_args(argv)
    p = load_profile(a.profile)
    if a.water:                                                    # [water-boundary]
        import fcg_waterboundary as WB
        return WB.cli(p, a)
    parts = a.parts.split(",") if a.parts else None
    if a.list or not (a.plan or a.run or a.analyse):
        print("%s  %s" % (p.get("title_id"), p.get("game")))
        for x in p["parts"]:
            print("  %-14s %-34s %s   [%s]" % (x["id"], " ".join("%s=%s" % kv for kv in x["env"].items()), x["name"], x.get("source", "")))
        for x in p.get("proposed_parts", []):
            print("  (missing) %-10s %s -- %s" % (x["id"], x["name"], x.get("why", "")))
        print("safety:", json.dumps(safety(p)))
    if a.plan:
        print(json.dumps(plan(p, parts, a.secs, a.at), indent=1))
    if a.analyse:
        base = a.analyse[0]; runs = dict(s.split("=", 1) for s in a.analyse[1:])
        r = analyse(p, base, runs, at=a.at, match=not a.no_match, baseline_repeat=a.repeat)
        print(json.dumps({"out_dir": r["out_dir"], "ranking": r["ranking"], "noise": r.get("noise") and r["noise"].get("vs_baseline"),
                          "parts": [{k: x.get(k) for k in ("part", "tag", "t", "t_same_time", "verdict")} for x in r["parts"]]}, indent=1, ensure_ascii=False))
    if a.run:
        r = run_bisect(p, parts, a.secs, a.at)
        print(json.dumps({"out_dir": r and r["out_dir"], "ranking": r and r["ranking"]}, indent=1))


if __name__ == "__main__":
    main()
