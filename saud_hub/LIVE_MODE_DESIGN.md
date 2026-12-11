# Live mode: which functions run while you play (design note)

Status: **not built.** No current build (Strikeforce rc*, Ratchet cl1*) writes a per-function hit log. The hub
already has the reader side: `hub_core.read_hits()` and the **Live** box in the Games panel (cyan rings on the map,
refreshed every 2 s) and `python saud_hub.py --hits FILE --json`.

What exists today and is used:
- `sf_sampler.py` / `saud_sampler.c` profiles (`profile_*.txt`): a 1 s CPU sample of a running exe, per thread, with
  `func_XXXXXXXX` symbols. The hub reads these as **ran (sampler)**: a sample, not every function that ran.
  Found for Strikeforce (`sfauto\battle_bench\**\profiles`); none found for Ratchet BCES00301.
- `hoststack_*.txt` and hang dumps name the functions on a thread's stack at one moment (used by screenshot -> functions).

## The change that is needed (inside the game exe, side build only)

1. In the lifter output, every `void func_XXXXXXXX(ppu_context* ctx) {` gets one line at the top:
   `SAUD_HIT(0xXXXXXXXX);` (done by a post-pass script over a COPY of `ppu_recomp_*.cpp`, never the originals).
2. `SAUD_HIT` (runtime layer, off unless `SAUD_FUNC_HITS=1`): `g_hits[hash(addr) & (N-1)]++` with a relaxed atomic
   add into a fixed table (N = 65536 slots of {addr, count}); no lock, no allocation. Cost when off: one predictable branch.
3. A writer thread every 1000 ms appends the slots that changed to `play_cwd\saud_func_hits.txt` and clears them.
4. File format (what the hub reads):
   ```
   # saud_func_hits v1 game=BCES00301 exe=cl1x start=2026-12-08T00:00:00
   <t_ms since start> func_XXXXXXXX <count in this interval>
   ```
5. Hub: Games -> Live -> choose the file; functions hit since the start get a cyan ring; screenshot -> functions can
   use the lines whose t_ms is near the screenshot time.

Rules: build it only as a new side exe with a new tag, after GAME_LOCK is free; nothing here launches a game.
