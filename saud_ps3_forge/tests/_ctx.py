import functools, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from forge import config


def local_data_missing():
    """Names of configured private inputs (your own decrypted ELF, funcmap, ...) that are not on this machine.
    External users on Linux / macOS do not have the author's local game files, so tests that need them skip."""
    try:
        p = config.load()["paths"]
    except Exception:                                   # noqa: BLE001
        return ["config"]
    miss = []
    for k in ("elf", "funcmap", "labels_scan", "ghidra_tables", "jt_targets", "jt_verified_v1", "jt_verified_v2"):
        v = p.get(k)
        if v and not os.path.isfile(v):
            miss.append(k)
    return miss


def require_local_data(*keys):
    p = config.load()["paths"]
    miss = [k for k in keys if not p.get(k) or not os.path.isfile(p[k])]
    if miss:
        raise unittest.SkipTest("local game data not available on this machine (%s); set SAUD_FORGE_DATA" % ", ".join(miss))


@functools.lru_cache(None)
def ctx():
    from forge.context import Context
    require_local_data("elf", "funcmap")
    c = Context(config.load(), log=lambda *a: None)
    return c


def cfg():
    return config.load()
