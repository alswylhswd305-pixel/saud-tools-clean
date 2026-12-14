# SAUD Sword - proof maps included in this release (2026-12-14)

Each game's proof map lives in `saud_hub/hub_cache/<game key>/funcmap_result.json`. The maps hold only addresses, function names,
hashes and rule results made by the SAUD tools. No game files (EBOOT, ELF, ISO, lifted C++ or assets) are included; you need your
own legally dumped game and your own conversion folder to run the tools on it.

Green % = green / (green + yellow + red). It is the share of functions identified and verified, NOT the share of the game that is playable.

| Title ID | Game | Key folder | Green | Yellow | Red | Total | Green % | Map |
|---|---|---|---|---|---|---|---|---|
| BCES00301 | Ratchet & Clank: Quest for Booty | BCES00301_c7ac8b | 26153 | 811 | 0 | 26964 | 96.99 | Pass 7 side map, 2026-12-13 |
| NPUA80480 | inFamous | NPUA80480_0455bc | 15680 | 12872 | 2 | 28554 | 54.91 | portable template pass 6, 2026-12-13 |
| BLJM60313 | Samurai Warriors 3 Z | BLJM60313_b625d7 | 11385 | 9908 | 0 | 21293 | 53.47 | portable template pass 6, 2026-12-13 |
| BLUS30471 | Dynasty Warriors: Strikeforce | BLUS30471 | 9645 | 8451 | 0 | 18096 | 53.30 | overnight side map, 2026-12-10 |

Paths inside each map's `summary.inputs` use the placeholder `%SAUD_CODEX_DIR%` (your Codex/workspace parent folder).

## Map lookup (hub_funcmap.resolve_result)
1. `hub_cache/<exact game key>/funcmap_result.json`
2. else the map with the most greens in `hub_cache/<TITLE_ID>/` or `hub_cache/<TITLE_ID>_*/` whose summary has the same TITLE_ID,
   so a different workspace hash for the same game still finds the shipped map.
3. else: "No funcmap yet - click Run Function Identification". A run writes only `hub_cache/<key>/` and refuses to overwrite an
   existing map unless `force=true`.
`GET /api/funcmap/resolve` lists which map every detected game uses.
