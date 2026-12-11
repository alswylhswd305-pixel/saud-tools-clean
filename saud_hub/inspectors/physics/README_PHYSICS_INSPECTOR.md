# SAUD Physics Inspector (SAUD Hub, Diagnose) — diagnosis only

<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root. -->

Question: at one game state, does the **simulation** of our PC build (guest memory) match the reference (RPCS3, or a
second PC baseline), and is a visible fault a **render** fault or a **physics / collision** fault?

## Read first: known issues (old knowledge before new work)
`python physics_inspector.py known --game BCES00301` lists the regression cases of a game, each with its source
file:line and how many times it was already worked on. Items worked on 2+ times are marked
`DO NOT RE-INVESTIGATE FROM SCRATCH` — build on what is written there.

## Commands
| command | what it does | starts a game? |
|---|---|---|
| `known --game G` | known physics issues (profile `physics_profiles\<TITLE>.json`) | no |
| `inspect --game G --state S --pc PC.csv [--ref RPCS3.csv] [--pc2 PC2.csv] [--image-pc P --image-ref R \| --imgdiff report.json]` | metrics + rule -> `results\<stamp>_<game>_<state>\findings.json` | no |
| `water --game G --dir partswitch_results\<stamp>_water_aba_<SW> [--annotate]` | reads a finished Water Boundary A->B->A (fcg_waterboundary.py, unchanged), adds R0/R3, gravity/jump numbers, red-box picture via annotate_shot.ps1 | no |
| `sample --game G --target pc\|rpcs3 --secs N --out T.csv` | read-only trace of the profile cells of an ALREADY running game | no (attaches only) |
| `locate-base --image rpcs3.exe --elf EBOOT.elf` | guest base of any process by a 2-part ELF signature (RPCS3 or our port) | no |
| `find-cell --game G --target rpcs3 --near X,Y,Z` | f32x3 candidates (e.g. the player position at the same checkpoint on RPCS3) | no |
| `schema` | shared finding schema (same as the Geometry Inspector) | no |

## Metrics (simulation, from guest memory)
position (x/z), ground height (y), lowest height (collision: floor penetration), horizontal speed, jump arcs
(rise, airtime, parabola-fit acceleration — not pure gravity when the game glides), water state (game flag or the
profile's measured height proxy), water surface height and buoyancy depth when a surface cell is known.

## Render vs physics rule (numbers only)
* **R0** a metric that differs between two PC baselines beyond its tolerance is *not repeatable* → `unknown`.
* **R1** simulation differs from the reference beyond tolerance → `physics` (`collision` for floor penetration).
* **R2** all simulation metrics match, the image metric differs → `render`.
* **R3** no RPCS3 simulation reference: the game's own simulation judges the picture (water visible but the player is
  above the measured surface → `render`, confidence *low*).
Tolerances live in the profile and are never tuned to make a run pass. Profile coordinates are measured reference
values with their source — never a fix. Nothing lowers water, removes geometry or writes into a game.

## Tests
`python test_physics_inspector.py` (or `RUN_PHYSICS_TESTS.bat`): synthetic planted faults, the recorded real Ratchet
run 20261208_135539_water_aba_DECKSKIP2 (copied to `fixtures\`), the memory layer, and a run-twice determinism check.
