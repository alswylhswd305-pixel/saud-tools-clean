# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""Record ON/OFF for the SAUD Hub Live board (Salem 2026-12-08).
While ON: the live timeline (every check colour change AND every live-switch flip) and the per-second ticks of that span are saved, and - if ffmpeg exists
on this PC - the game window is captured to video.mp4.  Everything goes to  saud_hub\\live_sessions\\rec_<stamp>\\  with a replay.html (video and timeline
marks side by side; open it in a browser).  ffmpeg is an EXTERNAL program started as its own process (not linked, not copied): the winget 'Gyan.FFmpeg full'
build is GPL, a separate program under its own licence, which is fine for running it.  Nothing is installed here; if ffmpeg is missing this says so and
still records the timeline.  The video start is within about 1 s of the timeline start (it is stamped when ffmpeg is spawned and when its file first
appears) - the replay uses that measured offset; it is not frame-exact."""
import ctypes, csv, glob, json, os, re, shutil, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import hub_live as L  # noqa: E402
import hub_preflight as PF  # noqa: E402

LIVE_DIR = L.LIVE_DIR
LICENCE_NOTE = "ffmpeg runs as a separate external program (winget Gyan.FFmpeg 'full' build = GPL v3, its own licence); nothing of it is copied into SAUD tools."


def find_ffmpeg():
    p = os.environ.get("SAUD_FFMPEG")
    if p and os.path.isfile(p):
        return p
    p = shutil.which("ffmpeg")
    if p:
        return p
    base = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WinGet", "Packages")
    for pat in ("Gyan.FFmpeg*\\**\\bin\\ffmpeg.exe", "Gyan.FFmpeg*\\**\\ffmpeg.exe"):
        hit = glob.glob(os.path.join(base, pat), recursive=True)
        if hit:
            return sorted(hit)[-1]
    return ""


def game_window(image=""):
    """-> (title, (x, y, w, h)) of the visible game window (class ps3recomp_d3d12) in physical pixels, or None."""
    try:
        u = ctypes.windll.user32
        try:
            u.SetProcessDPIAware()
        except Exception:
            pass
        want_pids = PF._pids(image) if image else set()
        found = []
        EP = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def cb(h, _):
            buf = ctypes.create_unicode_buffer(128); u.GetClassNameW(h, buf, 128)
            if buf.value == "ps3recomp_d3d12" and u.IsWindowVisible(h):
                pid = ctypes.c_ulong(0); u.GetWindowThreadProcessId(h, ctypes.byref(pid))
                t = ctypes.create_unicode_buffer(256); u.GetWindowTextW(h, t, 256)
                class R(ctypes.Structure):
                    _fields_ = [("l", ctypes.c_long), ("t", ctypes.c_long), ("r", ctypes.c_long), ("b", ctypes.c_long)]
                r = R(); u.GetWindowRect(h, ctypes.byref(r))
                found.append((pid.value, t.value, (r.l, r.t, r.r - r.l, r.b - r.t)))
            return True
        u.EnumWindows(EP(cb), 0)
        if want_pids:
            for pid, title, rect in found:
                if pid in want_pids:
                    return (title, rect)
        return (found[0][1], found[0][2]) if found else None
    except Exception:
        return None


def ffmpeg_cmd(ff, rect, out, fps=30, width=1280, encoder="libx264"):
    x, y, w, h = rect
    w -= w % 2; h -= h % 2
    enc = ["-c:v", "h264_nvenc", "-preset", "p1", "-cq", "28"] if encoder == "h264_nvenc" else ["-c:v", "libx264", "-preset", "ultrafast", "-crf", "30"]
    return [ff, "-hide_banner", "-loglevel", "error", "-y", "-f", "gdigrab", "-framerate", str(fps), "-offset_x", str(x), "-offset_y", str(y),
            "-video_size", f"{w}x{h}", "-draw_mouse", "0", "-i", "desktop", "-vf", f"scale={width}:-2"] + enc + ["-pix_fmt", "yuv420p", "-movflags", "+frag_keyframe+empty_moov", out]


class RecSession:
    def __init__(self, board, now, base=LIVE_DIR, game="", ffmpeg=None, window_fn=game_window, popen=subprocess.Popen, ticker=None, image=""):
        self.b, self.now, self.base, self.game = board, now, base, game
        self.image = image
        if not self.image and game:
            try:
                self.image = PF.get_game(game).get("process_image", "")
            except Exception:
                self.image = ""
        self.ff = find_ffmpeg() if ffmpeg is None else ffmpeg
        self.window_fn, self.popen = window_fn, popen
        self.on = False; self.dir = ""; self.proc = None; self.t0 = self.t1 = 0.0; self.info = {}; self.lock = threading.Lock()

    def state(self):
        d = {"on": self.on, "dir": os.path.basename(self.dir) if self.dir else "", "path": self.dir, "elapsed_s": round(self.now() - self.t0, 1) if self.on else 0,
             "ffmpeg": self.ff or "", "ffmpeg_found": bool(self.ff), "video": bool(self.proc and self.proc.poll() is None), "note": LICENCE_NOTE}
        d.update({k: v for k, v in self.info.items() if k in ("video_status", "files", "video_lag_s")})
        return d

    def start(self):
        with self.lock:
            if self.on:
                return self.state()
            stamp = time.strftime("%Y%m%d_%H%M%S"); self.dir = os.path.join(self.base, f"rec_{stamp}")
            n = 1
            while os.path.exists(self.dir):
                n += 1; self.dir = os.path.join(self.base, f"rec_{stamp}_{n}")
            os.makedirs(self.dir)
            self.t0 = self.now(); self.info = {"video_status": ""}; self.on = True
            if not self.ff:
                self.info["video_status"] = "no video: ffmpeg was not found on this PC (nothing installed). Timeline only. winget Gyan.FFmpeg is the open-source option (GPL build) if you want video."
                return self.state()
            w = self.window_fn(self.image) if self.window_fn is game_window else self.window_fn()
            if not w:
                self.info["video_status"] = "no video: the game window was not found (it must be visible, not minimized). Timeline only."
                return self.state()
            out = os.path.join(self.dir, "video.mp4")
            enc = "libx264"
            try:
                enc = "h264_nvenc" if "h264_nvenc" in subprocess.run([self.ff, "-hide_banner", "-encoders"], capture_output=True, text=True, timeout=15).stdout else "libx264"
            except Exception:
                pass
            spawn = time.time()
            try:
                self.proc = self.popen(ffmpeg_cmd(self.ff, w[1], out, encoder=enc), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                       stderr=open(os.path.join(self.dir, "ffmpeg_stderr.log"), "wb"))
            except OSError as e:
                self.info["video_status"] = f"no video: ffmpeg did not start ({e})"; self.proc = None
                return self.state()
            lag = None
            for _ in range(40):                                 # up to 4 s: when does the file first get bytes
                if os.path.isfile(out) and os.path.getsize(out) > 0:
                    lag = time.time() - spawn; break
                if self.proc.poll() is not None:
                    break
                time.sleep(0.1)
            self.info["video_lag_s"] = round(lag, 2) if lag is not None else None
            self.info["video_status"] = f"recording the game window {w[1][2]}x{w[1][3]} with {enc}" if lag is not None and self.proc.poll() is None else \
                "video failed to start (see ffmpeg_stderr.log)"
            self.info["encoder"] = enc; self.info["window"] = {"title": w[0], "rect": list(w[1])}
            return self.state()

    def stop(self):
        with self.lock:
            if not self.on:
                return self.state()
            self.on = False; self.t1 = self.now()
            vs = self.info.get("video_status", "")
            if self.proc is not None:
                try:
                    if self.proc.poll() is None:
                        try:
                            self.proc.stdin.write(b"q"); self.proc.stdin.flush()
                        except Exception:
                            pass
                        try:
                            self.proc.wait(timeout=15)
                        except Exception:
                            self.proc.terminate()           # only the process this recorder started
                            try: self.proc.wait(timeout=5)
                            except Exception: self.proc.kill()
                    self.info["ffmpeg_exit"] = self.proc.returncode
                finally:
                    self.proc = None
            return self._save(vs)

    def _save(self, vs):
        b, t0, t1 = self.b, self.t0, self.t1
        evs = [e for e in sorted(b.events, key=lambda e: e["t"]) if t0 - 0.001 <= e["t"] <= t1 + 0.001]
        with open(os.path.join(self.dir, "timeline.csv"), "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f); w.writerow(["t_s_in_recording", "session_t_s", "clock", "check", "title", "from", "to", "kind", "value", "detail"])
            for e in evs:
                w.writerow([round(e["t"] - t0, 2), e["t"], e["clock"], e["check"], e["title"], e["from"], e["to"], e["kind"], "" if e["value"] is None else e["value"], e["detail"]])
        ticks = [(round(t - t0, 1), {c: [st[c][0], st[c][1]] for c in L.CHECK_IDS}) for t, st in b.ticks if t0 <= t <= t1]
        with open(os.path.join(self.dir, "ticks.csv"), "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f); w.writerow(["t_s_in_recording"] + [f"{c}_status" for c in L.CHECK_IDS] + [f"{c}_value" for c in L.CHECK_IDS])
            for t, st in ticks:
                w.writerow([t] + [st[c][0] for c in L.CHECK_IDS] + ["" if st[c][1] is None else st[c][1] for c in L.CHECK_IDS])
        vid = os.path.join(self.dir, "video.mp4"); has_v = os.path.isfile(vid) and os.path.getsize(vid) > 0
        lag = self.info.get("video_lag_s") or 0.0
        meta = {"saved": time.strftime("%Y-%m-%d %H:%M:%S"), "game": self.game, "session_t0": round(t0, 2), "session_t1": round(t1, 2), "duration_s": round(t1 - t0, 1),
                "video": "video.mp4" if has_v else "", "video_status": vs, "video_start_offset_s": lag, "video_sync": "within about 1 s (offset measured at ffmpeg start)",
                "ffmpeg": self.ff, "licence_note": LICENCE_NOTE, "events": len(evs), "toggle_events": sum(1 for e in evs if e["kind"] == "toggle"), "ticks": len(ticks),
                "encoder": self.info.get("encoder", ""), "window": self.info.get("window", {})}
        data = {"meta": meta, "events": [{"t": round(e["t"] - t0, 2), "clock": e["clock"], "check": e["check"], "title": e["title"], "from": e["from"], "to": e["to"], "kind": e["kind"],
                                          "detail": e["detail"]} for e in evs], "ticks": ticks, "ids": L.CHECK_IDS}
        with open(os.path.join(self.dir, "recording.json"), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        with open(os.path.join(self.dir, "replay.html"), "w", encoding="utf-8") as f:
            f.write(REPLAY_HTML.replace("/*DATA*/null", json.dumps(data)))
        files = {}
        for n in sorted(os.listdir(self.dir)):
            files[n] = os.path.getsize(os.path.join(self.dir, n))
        meta["files"] = files
        with open(os.path.join(self.dir, "recording.json"), "w", encoding="utf-8") as f:
            data["meta"] = meta; json.dump(data, f, indent=1)
        self.info["files"] = files
        return self.state()


def list_recordings(base=LIVE_DIR):
    out = []
    for d in sorted(glob.glob(os.path.join(base, "rec_*")), reverse=True):
        try:
            m = json.load(open(os.path.join(d, "recording.json"), encoding="utf-8"))["meta"]
        except Exception:
            m = {}
        out.append({"dir": os.path.basename(d), "path": d, "duration_s": m.get("duration_s"), "video": bool(m.get("video")), "events": m.get("events"), "files": m.get("files", {})})
    return out


REPLAY_HTML = r"""<!doctype html><html><head><meta charset="utf-8"><title>SAUD Live recording replay</title>
<style>body{background:#10141b;color:#dde3ee;font:14px Segoe UI,Arial,sans-serif;margin:0;padding:10px}.row{display:flex;gap:12px;align-items:flex-start}
.l{flex:3;min-width:0}.r{flex:2;min-width:300px}video{width:100%;background:#000}.ev{padding:3px 6px;cursor:pointer;border-bottom:1px solid #222a36}.ev:hover{background:#1b2431}.ev.now{background:#26354d}
.chip{display:inline-block;min-width:54px;text-align:center;border-radius:4px;margin:2px;padding:2px 4px;color:#000;font-weight:600}.green{background:#3fbf6f}.yellow{background:#e5c43a}.red{background:#e5524a}.grey{background:#6b7480;color:#fff}
.toggle{color:#7ec8ff}.small{color:#8c97a8;font-size:12px}#bar{position:relative;height:26px;background:#1b2431;margin:6px 0}.mk{position:absolute;top:0;width:2px;height:26px}</style></head><body>
<h3 style="margin:4px 0">Recording replay <span class="small" id="meta"></span></h3>
<div class="row"><div class="l"><video id="v" controls></video><div id="novid" class="small"></div><div id="bar"></div><div id="chips"></div><div class="small" id="cur"></div></div>
<div class="r"><div class="small">Timeline marks (click = jump). Blue = a live-switch flip, others = a check changing colour.</div><div id="evs" style="max-height:80vh;overflow:auto"></div></div></div>
<script>
const D=/*DATA*/null; const v=document.getElementById('v'); const off=D.meta.video_start_offset_s||0;
document.getElementById('meta').textContent=D.meta.game+' - '+D.meta.duration_s+' s - '+D.meta.events+' events ('+D.meta.toggle_events+' switch flips) - saved '+D.meta.saved;
if(D.meta.video){v.src=D.meta.video}else{v.style.display='none';document.getElementById('novid').textContent=D.meta.video_status||'no video was recorded (timeline only)'}
function fmt(t){t=Math.max(0,t);return Math.floor(t/60)+':'+String(Math.floor(t%60)).padStart(2,'0')}
const evs=document.getElementById('evs'); const bar=document.getElementById('bar'); const dur=Math.max(1,D.meta.duration_s);
D.events.forEach((e,i)=>{const d=document.createElement('div'); d.className='ev '+(e.kind=='toggle'?'toggle':''); d.id='e'+i; d.textContent=fmt(e.t)+'  '+e.check+'  '+e.from+' > '+e.to+'  '+(e.detail||'').slice(0,90);
 d.onclick=()=>{ if(D.meta.video){v.currentTime=Math.max(0,e.t-off)} showAt(e.t)}; evs.appendChild(d);
 const m=document.createElement('div'); m.className='mk'; m.style.left=(100*e.t/dur)+'%'; m.style.background=e.kind=='toggle'?'#7ec8ff':({green:'#3fbf6f',yellow:'#e5c43a',red:'#e5524a'}[e.to]||'#aaa'); m.title=d.textContent; bar.appendChild(m)});
function showAt(t){let k=-1; for(let i=0;i<D.ticks.length;i++){if(D.ticks[i][0]<=t)k=i;else break}
 const ch=document.getElementById('chips'); ch.innerHTML=''; if(k>=0){const st=D.ticks[k][1]; D.ids.forEach(c=>{const s=document.createElement('span'); s.className='chip '+st[c][0]; s.textContent=c+(st[c][1]==null?'':' '+(+st[c][1]).toFixed(1)); ch.appendChild(s)})}
 document.getElementById('cur').textContent='at '+fmt(t)+' of the recording';
 let n=-1; D.events.forEach((e,i)=>{if(e.t<=t)n=i}); document.querySelectorAll('.ev').forEach(x=>x.classList.remove('now')); if(n>=0)document.getElementById('e'+n).classList.add('now')}
v.ontimeupdate=()=>showAt(v.currentTime+off); showAt(0);
</script></body></html>"""
