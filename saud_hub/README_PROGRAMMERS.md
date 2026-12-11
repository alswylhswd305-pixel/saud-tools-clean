# SAUD Hub - quick guide for programmers

SAUD Hub compares a PS3 game's original functions (found in the decrypted EBOOT) with the C++ that ps3recomp produced.

## Colours

* **green** - the function was converted and has no TODO left (in the map: also seen running in a sampler profile).
* **yellow** - converted but not seen running (map), or merged into another function (coverage list).
* **red-real** - real work left: an instruction the lifter did not translate, or a branch into code it could not decode.
* **grey, "data, harmless"** - the only TODOs are `.word` values that look like data (small ints, impossible opcodes,
  float constants). The lifter walked into a data table; the code itself is fine.
* **missing** - in the original list, no C++ body.

Coverage % is a function count. It is **not** how much of the game is playable.

## Part Switch

Part Switch turns off one part of the game at a time with a real kill switch (an environment variable such as
`SAUD_SPU_RECOMP_OFF=1`, which sends all lifted SPU job code to the interpreter), takes the same screenshot at the same
time, and compares it with the reference. If the broken area changes when a part is off, that part is involved.
Parts are listed per game in `partswitch_profiles/<TITLE_ID>.json` (env, source line, risk). A game with no profile has
no Part Switch. `--partswitch --plan` only prints the plan; it does not start the game. A real run respects the game lock file.

## Data

Everything the hub writes goes to `hub_cache/`. Game folders are only read.

## License

SPDX-License-Identifier: AGPL-3.0-or-later. See `LICENSE`, `NOTICE` and `COMMERCIAL-LICENSE.md` in the repository root.
