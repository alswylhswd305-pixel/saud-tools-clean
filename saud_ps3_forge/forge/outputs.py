# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared helpers for the v1.0 static tools: read-only inputs (SHA-256 guard), fresh output folders, no overwrite.

Outputs go to <forge_root>/runs/<timestamp>_<tool>/ by default, or to a folder the user names with --out. A file that
already exists is never overwritten, and an output path that is one of the guarded inputs is refused."""
import datetime, json, os

from . import safety

FORGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def out_dir(out, tool, inputs=()):
    if out:
        d = os.path.abspath(out)
    else:
        d = os.path.join(os.environ.get("SAUD_FORGE_ROOT", FORGE_ROOT), "runs",
                         datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f") + "_" + tool)
    dn = safety._norm(d)
    for p in inputs:
        if p and safety._norm(p) == dn:
            raise safety.SafetyError("output folder is an input: %s" % d)
    os.makedirs(d, exist_ok=True)
    return d


class Writer:
    def __init__(self, d, inputs=()):
        self.d = d
        self.inputs = {safety._norm(p) for p in inputs if p}
        self.files = []

    def path(self, name):
        p = os.path.join(self.d, name)
        n = safety._norm(p)
        if n in self.inputs:
            raise safety.SafetyError("refusing to write over an input: %s" % p)
        if os.path.exists(p):
            raise safety.SafetyError("refusing to overwrite existing file: %s" % p)
        return p

    def text(self, name, text):
        p = self.path(name)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        self.files.append(p)
        return p

    def json(self, name, obj):
        return self.text(name, json.dumps(obj, indent=1, ensure_ascii=True, sort_keys=False) + "\n")


def guard(paths):
    return safety.Guard([p for p in paths if p and os.path.isfile(p)])


def hx(v):
    return int(str(v), 0) if not isinstance(v, int) else v
