# Ratchet & Clank (BCES00301) - static review report, 2026-12-11

## English

Side-copy static verification of the PS3 -> native PC C++ lift of one game. All numbers are script output; no game file, map or original was modified. This folder contains only statistics and tables. It contains no game files, no lifted game code, and no executables.

### Function board

| Item | Count |
|---|---|
| Real functions in the lift (100% lifted to native PC C++) | 26,964 |
| Green (name proven) | 20,930 (77.62%) |
| Yellow (lifted, name not yet proven) | 6,034 (22.38%) |
| Red | 0 |

### Yellow audit, batches B1-B3C (6,034 functions)

| Result | Count |
|---|---|
| verified_strict | 0 |
| needs_review | 657 |
| failed | 5,377 |
| optimization candidates | 3,020 |

Yellow means "lifted but identity not proven", not "unconverted". Nothing was promoted to green.

### PS3-style patterns found (functions)

| Pattern | Functions |
|---|---|
| Big-endian guest memory access (vm_read / vm_write) | 6,002 |
| PPU register-file state (ctx->gpr / fpr / cr / vr) | 6,011 |
| PS3 / SPU / RSX calls | 298 |

### Restructuring feasibility (functions)

| Class | Functions |
|---|---|
| Standalone little-endian native candidates | 15 |
| Internal cleanup only (no non-stack guest writes) | 2,107 |
| Must keep big-endian guest-memory boundary | 3,912 |

### Contradicted name proposals

4 (Batch 1) + 50 (Batches 2-3C) = 54. See `CONTRADICTIONS_50.md`. Full batch table: `B1_B3C_SUMMARY.txt`.
