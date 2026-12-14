# Copyright (C) 2026 the repository owner (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Loads config.toml (paths only; falls back to config.example.toml). Env FORGE_CONFIG overrides the file location.
Env SAUD_FORGE_ROOT overrides forge_root. ${NAME} in path values is expanded from the environment."""
import os, tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(path=None):
    default = os.path.join(ROOT, "config.toml")
    if not os.path.exists(default):
        default = os.path.join(ROOT, "config.example.toml")
    path = path or os.environ.get("FORGE_CONFIG") or default
    with open(path, "rb") as f:
        cfg = tomllib.load(f)
    p = cfg.setdefault("paths", {})
    for k, v in list(p.items()):
        if isinstance(v, str):
            p[k] = os.path.expandvars(v)
    p.setdefault("forge_root", os.environ.get("SAUD_FORGE_ROOT", ROOT))
    d = p.get("ghidra_project_dir")
    if d and not os.path.isabs(d):
        p["ghidra_project_dir"] = os.path.join(p["forge_root"], d)
    cfg["_file"] = path
    return cfg


def originals(cfg):
    """Input files that must never change (checked by SHA-256 before and after every run)."""
    p = cfg["paths"]
    keys = ["elf", "funcmap", "labels_scan", "ghidra_tables", "jt_targets", "jt_verified_v1", "jt_verified_v2",
            "split_half1", "split_half2"]                     # split files added 2026-12-13 (staged)
    return [p[k] for k in keys if p.get(k)] + list(p.get("attempts_logs") or [])
