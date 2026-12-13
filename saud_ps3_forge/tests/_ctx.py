import functools, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from forge import config


@functools.lru_cache(None)
def ctx():
    from forge.context import Context
    c = Context(config.load(), log=lambda *a: None)
    return c


def cfg():
    return config.load()
