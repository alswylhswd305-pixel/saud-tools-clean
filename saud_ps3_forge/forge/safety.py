# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Safety layer: every write goes through here.

* safe_path()  refuses any path outside <forge_root>/runs or <forge_root>/reports (after resolving .., links, case).
* sha256 snapshots of the original inputs before and after a run; any change is a hard failure.
* No delete function exists on purpose: replaced files are moved to superseded/ by the caller (never removed).
"""
import hashlib, json, os, time


class SafetyError(Exception):
    pass


def _norm(p):
    return os.path.normcase(os.path.realpath(os.path.abspath(p)))


def allowed_roots(forge_root):
    return [_norm(os.path.join(forge_root, "runs")), _norm(os.path.join(forge_root, "reports"))]


def safe_path(path, forge_root):
    n = _norm(path)
    for r in allowed_roots(forge_root):
        if n == r or n.startswith(r + os.sep):
            return n
    raise SafetyError("write refused outside runs/ or reports/: %s" % path)


def write_text(path, text, forge_root):
    p = safe_path(path, forge_root)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if os.path.exists(p):
        raise SafetyError("refusing to overwrite existing file: %s" % path)
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return p


def write_json(path, obj, forge_root, indent=1):
    return write_text(path, json.dumps(obj, indent=indent, ensure_ascii=True), forge_root)


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def snapshot(paths):
    out = {}
    for p in paths:
        st = os.stat(p)
        out[p] = {"sha256": sha256_file(p), "size": st.st_size, "mtime": int(st.st_mtime)}
    return out


def compare(before, after):
    """-> list of changed paths (empty list = all originals unchanged)."""
    bad = [p for p in before if p not in after or before[p]["sha256"] != after[p]["sha256"] or before[p]["size"] != after[p]["size"]]
    return bad


class Guard:
    """with Guard(originals): ... -> raises SafetyError if any original changed during the block."""

    def __init__(self, paths):
        self.paths = list(paths)
        self.before = self.after = None

    def __enter__(self):
        self.before = snapshot(self.paths)
        self.t0 = time.time()
        return self

    def __exit__(self, et, ev, tb):
        self.after = snapshot(self.paths)
        self.changed = compare(self.before, self.after)
        if self.changed and et is None:
            raise SafetyError("ORIGINAL FILES CHANGED: %s" % self.changed)
        return False
