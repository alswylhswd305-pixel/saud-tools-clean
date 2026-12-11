# Screenshot -> functions (design note and what works now)

**Works now (Games panel -> "Screenshot -> functions", or `saud_hub.py --shot-functions RUN_DIR --shot PNG --json`):**
pick a bug screenshot and its run folder. The hub reads every record in that folder that names functions:
`profile_*.txt` (sf_sampler), `hoststack_*.txt`, `*hangdump*.txt`, `saud_func_hits*.txt`. Each record's time comes
from `HHMMSS` in its file name, else its modified time; the screenshot's time the same way. Records within ±N seconds
(default 30) are listed first with their top functions, then the others.

Honest limits: no current build logs functions per frame. So the answer is "named in a record taken around that
time", not "drew this frame". Ratchet cl1* run folders hold `peek_periodic.txt` (guest memory), `window.csv` (FPS and
draws per 2 s) and RenderDoc captures, which do not name functions; a few hold `hoststack_*.txt` (one host stack).

To get a per-frame answer: the live hits file (LIVE_MODE_DESIGN.md) plus the frame counter in its header line, or
a RenderDoc capture with the draw call's caller recorded (`SAUD_RSX_CALLER=1` would need a runtime change).
