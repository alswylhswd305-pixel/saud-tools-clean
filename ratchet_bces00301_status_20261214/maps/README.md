# maps: function-map results (sanitized, review-only)

| File | What |
|---|---|
| `funcmap_pass9_run3_sanitized.json.gz` | the final pass 9 map (after run 3 and the interior labels): 26964 counted functions (31976 rows in the file, see below) |
| `funcmap_pass10_final_sanitized.json.gz` | the final pass 10 map, 2026-12-14: 26964 counted functions (31976 rows in the file); **green 26626, yellow 338 (337 interior labels + 1), red 0** |

SHA-256 of the files as published:

```
92a71802d43cd89815816f4dbb6e863aa0b7a9e7bd7a128ba46a8d9a1d59e868  funcmap_pass10_final_sanitized.json.gz
b8a83b3694fb7ca7af0fec5e5540d43453df08b88ad1dff05314e1473e6a18b9  funcmap_pass9_run3_sanitized.json.gz
```

Format: gzip of one JSON object: `summary`, `rows` (one per row: address, end, size, state, name, rule, proof-pass and review flags), `_publication_note`.
Each file is under 2 MB. The 31976 rows are the 26964 counted functions plus 5012 `not code` rows (data in an executable-looking range; excluded from the totals by the map's own rule).

## What was removed before publishing

These maps come from analysing the game's code, so they were cleaned: no instruction bytes, no code dumps, no game strings.

* The fields `job`, `hint`, `file`, `line`, `strings` and `checks` were dropped from every row; `checks_all_ok` (true or false) was added.
* Any `evidence` text that spelled out 3 or more instructions was replaced by its heading plus `[instruction listing removed for publication]` (2398 rows).
* What stays: addresses, state (green, yellow, red, interior label), the rule or stage that decided it, the proof pass, flags, and the flags; the reason a yellow row stays yellow is in `../pass10_p13/reports/`, not in the map.

## How to use them

Read-only review: how many rows each rule gained, which rows are flagged for review (`p13_ill0_review`, `p13_ill0_dep_review`), and what the
yellow row's reason is. **The proof engine cannot be run from these files**, because the removed fields are inputs of the engine. To
reproduce a map, run the engine on your own decrypted EBOOT and your own map (see `../pass08_to_pass12/README.md`).
