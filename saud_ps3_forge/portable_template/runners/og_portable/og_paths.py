# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""og_paths.py - where the portable overnight_green.py / overnight_cfg5.py find their per-game tools.

Replaces the three hard-coded per-game paths of the original scripts (hub folder, name-verify folder, verified_tables.json) with
values read from the game's game_config.toml, section [hub_tools]. It also tells overnight_green.py where this run's side map and
logs live (data_root: env SAUD_OG_DATA, else the active stage's data_dir from the config, else this folder).
The config is found in this order:
  1. the config the runner already loaded (game_config._ACTIVE, set by run_p4.py / run_p5.py via --config);
  2. the environment variable SAUD_GAME_CONFIG = path of a game_config.toml;
  3. '--config PATH' (or '--config=PATH') on the command line; it is removed from sys.argv so the scripts' own positional
     arguments (GAMEKEY METHOD [LABEL]) keep working.
Reads only the TOML file. Uses only the standard library plus runners/game_config.py. Never writes anything."""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_RUNNERS = os.path.dirname(_HERE)
if _RUNNERS not in sys.path:
    sys.path.insert(0, _RUNNERS)
import game_config as _GC  # noqa: E402

_CFG = None


def _strip_cli_config():
    a = sys.argv
    for i, x in enumerate(a):
        if x == "--config" and i + 1 < len(a):
            v = a[i + 1]
            del a[i:i + 2]
            return v
        if x.startswith("--config="):
            v = x.split("=", 1)[1]
            del a[i]
            return v
    return None


_CLI = _strip_cli_config()


def cfg():
    global _CFG
    if _CFG is not None:
        return _CFG
    c = _GC._ACTIVE.get("cfg")
    if c is None:
        path = os.environ.get("SAUD_GAME_CONFIG") or _CLI
        if not path:
            raise RuntimeError("og_paths: no game config. Pass --config games/<TITLE_ID>/game_config.toml or set SAUD_GAME_CONFIG.")
        c = _GC.load(path)
    _CFG = c
    return c


def data_root():
    """folder that holds <key>/funcmap_result_SIDE.json and the logs of this run (read-only lookup, creates nothing)."""
    v = os.environ.get("SAUD_OG_DATA")
    if v:
        return v
    st = _GC._ACTIVE.get("stage")
    if st in _GC.STAGES:
        d = cfg().stage(st).data_dir
        if d:
            return d
    return _HERE


def hub_dir():
    v = cfg().hub_tools.hub_dir
    if not v:
        raise RuntimeError("og_paths: [hub_tools].hub_dir is empty in %s" % cfg().path)
    return v


def name_verify_dir():
    v = cfg().hub_tools.name_verify_dir
    if not v:
        raise RuntimeError("og_paths: [hub_tools].name_verify_dir is empty in %s" % cfg().path)
    return v


def verified_tables():
    """'' when this game has no hand-verified jump-table file (overnight_cfg5 then simply skips the fallback)."""
    return cfg().hub_tools.verified_tables
