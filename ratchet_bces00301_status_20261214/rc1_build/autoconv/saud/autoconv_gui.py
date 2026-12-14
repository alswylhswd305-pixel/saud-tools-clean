"""saud.autoconv_gui -- SAUD PS3 AutoConverter window: pick a game, press Convert.

Start: SAUD_PS3_AutoConverter.vbs (no console) or  python -m saud.autoconv_gui
Tk (Python standard library, PSF licence). The engine (saud.autoconv) runs in a worker thread; this window only shows
its events. Closing the window stops the engine's own child process (never anything else) and keeps the saved state.
"""
import os, queue, subprocess, sys, threading, tkinter as tk
from tkinter import filedialog, messagebox, ttk

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from saud import autoconv  # noqa: E402

ICON = {"PASS": "✔", "FAIL": "✖", "NEEDS_USER": "⛔", "DEFERRED": "⏸", "RUNNING": "▶", "PENDING": "·", "STOPPED": "■"}
VERDICT_AR = {"COMPLETE": "Complete: all stages passed (boot test)",
              "COMPLETE_BASE_ONLY": "Base build works; feature layer did not succeed yet",
              "COMPLETE_UNPROVEN": "Boots and passed core checks, but some play-test items were NOT reached or FAILED (see the report)",
              "STOPPED_NEEDS_USER": "Stopped: a step from you is needed (see the report)",
              "PAUSED_DEFERRED": "Deferred: another game is already running",
              "STOPPED_FAILED": "Stopped: a problem was not fixed automatically (see the report)",
              "STOPPED_BY_USER": "Stopped", "ENGINE_ERROR": "Engine error (see the log)"}


def is_converted_game_dir(path):
    """True if `path` looks like a finished (or in-progress) converted game folder."""
    if not path or not os.path.isdir(path):
        return False
    has_elf = os.path.isdir(os.path.join(path, "elf")) or os.path.isfile(
        os.path.join(path, "elf", "EBOOT.elf"))
    has_project = any(os.path.exists(os.path.join(path, name))
                      for name in ("analysis.json", "project", "out", "build"))
    return has_elf and has_project


def list_converted_subfolders(work_dir):
    """Converted TITLE_ID-style (or other) subfolders inside a work directory."""
    found = []
    if not work_dir or not os.path.isdir(work_dir):
        return found
    try:
        names = os.listdir(work_dir)
    except OSError:
        return found
    for name in sorted(names):
        child = os.path.join(work_dir, name)
        if is_converted_game_dir(child):
            found.append(child)
    return found


def resolve_verify_game_dir(work_dir, engine_wdir=None, title_id=None):
    """Choose the folder the link verifier should open.

    Prefer the active engine work folder or a uniquely converted TITLE_ID
    subfolder. If several converted games sit in the work directory and
    none is selected, return the work directory so the user can browse.
    """
    work_dir = os.path.normpath(work_dir) if work_dir else ""
    if engine_wdir and os.path.isdir(engine_wdir):
        return os.path.abspath(engine_wdir)
    if work_dir and is_converted_game_dir(work_dir):
        return os.path.abspath(work_dir)
    if title_id and work_dir:
        hinted = os.path.join(work_dir, str(title_id).strip())
        if is_converted_game_dir(hinted):
            return os.path.abspath(hinted)
    found = list_converted_subfolders(work_dir)
    if len(found) == 1:
        return os.path.abspath(found[0])
    return os.path.abspath(work_dir) if work_dir else work_dir


def verifier_command(game_dir=None, python_exe=None):
    """Return (argv, cwd) for launching the link verifier GUI."""
    tool_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    exe = python_exe or sys.executable
    if exe and exe.lower().endswith("python.exe"):
        pyw = exe[:-10] + "pythonw.exe"
        if os.path.isfile(pyw):
            exe = pyw
    cmd = [exe, "-m", "saud.link_verifier", "--gui"]
    if game_dir:
        cmd.append(game_dir)
    return cmd, tool_root


def launch_link_verifier(game_dir=None):
    """Open the verifier in its own process so this window stays usable."""
    cmd, cwd = verifier_command(game_dir)
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    flags = 0
    if sys.platform == "win32":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    subprocess.Popen(cmd, cwd=cwd, env=env, close_fds=True, creationflags=flags)


class App:
    def __init__(self, root):
        self.root, self.q, self.engine, self.report = root, queue.Queue(), None, None
        root.title("SAUD PS3 AutoConverter")
        root.geometry("1000x700"); root.minsize(820, 560)
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure("Big.TButton", font=("Segoe UI", 14, "bold"), padding=10)
        top = ttk.Frame(root, padding=10); top.pack(fill="x")
        ttk.Label(top, text="SAUD PS3 AutoConverter", font=("Segoe UI", 16, "bold")).pack(side="left")
        ttk.Label(top, text="  Pick a game, then press Convert: analyze, convert, build, run, test, diagnose and fix automatically",
                  font=("Segoe UI", 10)).pack(side="left")

        src = ttk.Frame(root, padding=(10, 0)); src.pack(fill="x")
        self.src = tk.StringVar()
        ttk.Label(src, text="Game (folder, ISO, or PKG):").pack(side="left")
        ttk.Entry(src, textvariable=self.src).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(src, text="Game folder...", command=self.pick_dir).pack(side="left")
        ttk.Button(src, text="ISO / PKG...", command=self.pick_iso).pack(side="left", padx=4)
        ttk.Button(src, text="Scan PS3 Games...", command=self.scan_games).pack(side="left")

        wk = ttk.Frame(root, padding=(10, 4)); wk.pack(fill="x")
        self.work = tk.StringVar(value=autoconv.DEFAULT_WORK)
        ttk.Label(wk, text="Work folder (copies go here only):").pack(side="left")
        ttk.Entry(wk, textvariable=self.work).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(wk, text="...", width=3, command=self.pick_work).pack(side="left")

        opts = ttk.Frame(root, padding=(10, 2)); opts.pack(fill="x")
        self.feat = tk.BooleanVar(value=False); self.arab = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text="SAUD feature layer (paused for now: F10, 4K, HDR) — after the full game is running",
                        variable=self.feat).pack(side="left")
        ttk.Checkbutton(opts, text="Automatic Arabic translation (optional, not available yet)", variable=self.arab).pack(side="left", padx=12)
        self.sysui = tk.BooleanVar(value=True)     # SAUD System UI: on by default, its own exe (stage system_ui)
        ttk.Checkbutton(opts, text="SAUD System UI (F10 / Guide / PS: quick menu, settings, button prompts, dialogs, exit) — on by default",
                        variable=self.sysui).pack(side="left", padx=12)

        opts2 = ttk.Frame(root, padding=(10, 0)); opts2.pack(fill="x")
        self.closeold = tk.BooleanVar(value=True)  # [saud-closeold] owner request 2026-12-04, default on
        ttk.Checkbutton(opts2, text="When done: close the older running copy of THIS game (same work folder only) and open the new build",
                        variable=self.closeold).pack(side="left")
        btn = ttk.Frame(root, padding=10); btn.pack(fill="x")
        self.convert = ttk.Button(btn, text="Convert  >", style="Big.TButton", command=self.start)
        self.convert.pack(side="left")
        self.stopb = ttk.Button(btn, text="Stop", command=self.stop, state="disabled"); self.stopb.pack(side="left", padx=8)
        self.repb = ttk.Button(btn, text="Open report", command=self.open_report, state="disabled"); self.repb.pack(side="left")
        ttk.Button(btn, text="Open work folder", command=self.open_work).pack(side="left", padx=8)
        ttk.Button(btn, text="Verify Links", command=self.open_verifier).pack(side="left")
        self.verdict = ttk.Label(btn, text="", font=("Segoe UI", 11, "bold")); self.verdict.pack(side="left", padx=10)

        self.pb = ttk.Progressbar(root, mode="determinate", maximum=1.0); self.pb.pack(fill="x", padx=10)
        body = ttk.PanedWindow(root, orient="horizontal"); body.pack(fill="both", expand=True, padx=10, pady=8)
        left = ttk.Frame(body); body.add(left, weight=1)
        self.tree = ttk.Treeview(left, columns=("st", "n", "msg"), show="tree headings", height=12)
        self.tree.heading("#0", text="Stage"); self.tree.heading("st", text="Status")
        self.tree.heading("n", text="Attempts"); self.tree.heading("msg", text="Details")
        self.tree.column("#0", width=200); self.tree.column("st", width=110); self.tree.column("n", width=60, anchor="center")
        self.tree.column("msg", width=260)
        for s in autoconv.STAGES:
            self.tree.insert("", "end", iid=s, text=f"{autoconv.STAGE_AR[s]}  ({s})", values=("· PENDING", "0", ""))
        self.tree.pack(fill="both", expand=True)
        right = ttk.Frame(body); body.add(right, weight=2)
        self.log = tk.Text(right, wrap="none", font=("Consolas", 9), height=20)
        sb = ttk.Scrollbar(right, command=self.log.yview); self.log.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.log.pack(fill="both", expand=True)
        self.status = ttk.Label(root, text="Ready", anchor="w", padding=(10, 2)); self.status.pack(fill="x")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(150, self.pump)

    def _set_source(self, path):
        if not path:
            return
        resolved, note = autoconv.resolve_game_source(os.path.normpath(path))
        self.src.set(resolved)
        if note:
            self.status.config(text=note)

    def pick_dir(self):
        d = filedialog.askdirectory(title="Choose a PS3 game folder (PS3_GAME, PARAM.SFO + USRDIR, or a folder that contains an ISO or PKG)")
        if d:
            self._set_source(d)

    def pick_iso(self):
        f = filedialog.askopenfilename(title="Choose a PS3 game ISO or PKG",
                                       filetypes=[("PS3 ISO or PKG", "*.iso;*.pkg"), ("PS3 ISO", "*.iso"),
                                                  ("PS3 PKG", "*.pkg"), ("All", "*.*")])
        if f:
            self._set_source(f)

    def pick_work(self):
        d = filedialog.askdirectory(title="Work folder")
        if d:
            self.work.set(os.path.normpath(d))

    def scan_games(self):
        win = tk.Toplevel(self.root)
        win.title("Scan for PS3 games")
        win.geometry("760x460")
        win.transient(self.root)
        ttk.Label(win, text="Games found (.iso and .pkg files, and folders with PS3_GAME / PARAM.SFO):").pack(anchor="w", padx=10, pady=(10, 4))
        mid = ttk.Frame(win); mid.pack(fill="both", expand=True, padx=10, pady=4)
        lb = tk.Listbox(mid, font=("Segoe UI", 10))
        sb = ttk.Scrollbar(mid, command=lb.yview); lb.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); lb.pack(fill="both", expand=True)
        st = ttk.Label(win, text="Scanning common folders...")
        st.pack(fill="x", padx=10)
        items = []

        def fill(roots):
            lb.delete(0, "end")
            items.clear()
            st.config(text="Scanning...")
            win.update_idletasks()
            found = autoconv.scan_ps3_games(roots)
            for row in found:
                items.append(row)
                lb.insert("end", "%-6s  %s    %s" % (row["kind"], row["name"], row["path"]))
            st.config(text="%d game(s) found." % len(found) if found else "No PS3 games found in that location.")

        def use_selected(_event=None):
            sel = lb.curselection()
            if not sel:
                messagebox.showinfo("Scan for PS3 games", "Select a game in the list first.", parent=win)
                return
            self._set_source(items[sel[0]]["path"])
            win.destroy()

        def choose_folder():
            d = filedialog.askdirectory(title="Choose a folder to scan for PS3 games", parent=win)
            if d:
                fill([d])

        btns = ttk.Frame(win, padding=10); btns.pack(fill="x")
        ttk.Button(btns, text="Scan common folders", command=lambda: fill(autoconv.default_scan_roots())).pack(side="left")
        ttk.Button(btns, text="Choose folder...", command=choose_folder).pack(side="left", padx=8)
        ttk.Button(btns, text="Use selected", command=use_selected).pack(side="right")
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right", padx=8)
        lb.bind("<Double-1>", use_selected)
        win.after(80, lambda: fill(autoconv.default_scan_roots()))

    def start(self):
        s = self.src.get().strip().strip('"')
        if s:
            resolved, note = autoconv.resolve_game_source(s)
            self.src.set(resolved)
            if note:
                self.status.config(text=note)
            s = resolved
        if not s or not os.path.exists(s):
            messagebox.showwarning("SAUD PS3 AutoConverter", "Choose a game folder, ISO, or PKG file first."); return
        if autoconv.is_protected(self.work.get()):
            messagebox.showerror("SAUD PS3 AutoConverter", "The work folder is inside a protected Strikeforce folder; choose another folder."); return
        for s_ in autoconv.STAGES:
            self.tree.item(s_, values=("· PENDING", "0", ""))
        self.log.delete("1.0", "end"); self.verdict.config(text=""); self.pb["value"] = 0
        self.convert.config(state="disabled"); self.stopb.config(state="normal"); self.repb.config(state="disabled")
        self.engine = autoconv.Engine(s, self.work.get(), on_event=lambda *a: self.q.put(a),
                                      features=self.feat.get(), arabic=self.arab.get(), system_ui=self.sysui.get(),
                                      close_old=self.closeold.get())
        threading.Thread(target=self.engine.run, daemon=True).start()
        self.status.config(text="Running... (you can close this window; state is saved and Convert resumes where it stopped)")

    def stop(self):
        if self.engine:
            self.engine.stop(); self.status.config(text="Stopping...")

    def pump(self):
        try:
            while True:
                ev = self.q.get_nowait()
                k = ev[0]
                if k in ("log", "tool"):
                    self.log.insert("end", ev[1] + "\n")
                    if int(self.log.index("end-1c").split(".")[0]) > 6000:
                        self.log.delete("1.0", "1000.0")
                    self.log.see("end")
                elif k == "stage":
                    st, status, n = ev[1], ev[2], ev[3]
                    msg = ev[4] if len(ev) > 4 else ""
                    self.tree.item(st, values=("%s %s" % (ICON.get(status, ""), status), str(n), str(msg)[:200]))
                    self.tree.see(st)
                    self.status.config(text="%s: %s" % (autoconv.STAGE_AR.get(st, st), status))
                elif k == "progress":
                    self.pb["value"] = ev[1]
                elif k == "done":
                    verdict, self.report = ev[1], ev[2]
                    self.verdict.config(text=VERDICT_AR.get(verdict, verdict),
                                        foreground="green" if verdict == "COMPLETE" else "#b06000")
                    self.convert.config(state="normal"); self.stopb.config(state="disabled")
                    if self.report:
                        self.repb.config(state="normal")
                        self.log.insert("end", "\nReport: %s\n" % self.report); self.log.see("end")
                    self.status.config(text="Finished. The report is ready." if self.report else "Finished.")
        except queue.Empty:
            pass
        self.root.after(150, self.pump)

    def open_report(self):
        if self.report and os.path.isfile(self.report):
            os.startfile(self.report)

    def open_work(self):
        d = getattr(self.engine, "wdir", None) or self.work.get()
        if os.path.isdir(d):
            os.startfile(d)

    def open_verifier(self):
        work = (self.work.get() or "").strip()
        engine_wdir = getattr(self.engine, "wdir", None) if self.engine else None
        title_id = None
        if self.engine:
            game = (getattr(self.engine, "state", None) or {}).get("game") or {}
            title_id = game.get("title_id")
        path = resolve_verify_game_dir(work, engine_wdir=engine_wdir, title_id=title_id)
        try:
            launch_link_verifier(path)
        except OSError as exc:
            messagebox.showerror(
                "SAUD PS3 AutoConverter",
                "Could not open the Code Alignment & Link Verifier:\n%s" % exc,
            )
            return
        self.status.config(text="Opened SAUD Code Alignment & Link Verifier: %s" % (path or "(browse)"))

    def close(self):
        if self.engine and self.convert["state"] == "disabled":
            if not messagebox.askyesno("SAUD PS3 AutoConverter", "A conversion is running. Stop it and close the window? (state is saved)"):
                return
            self.engine.stop()
        self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
