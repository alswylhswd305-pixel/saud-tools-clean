# Red function fix tool (fcg_redfix)

A small tool that works with First Connection Game. It looks for the lines the converter did not translate, which are marked `/* TODO: ... */` in the `ppu_recomp_*.cpp` files, and fixes only the certain cases that do not change how the game behaves.

## What it does, in order
1. **Makes a side copy** of the converted code folder and works only on it. It never touches the original folder `project\recompiled`. The copy is named like `recompiled_redfix_20261207_180000`.
2. **Reads every TODO** and groups them by instruction type.
3. **Fixes in batches**, and every batch is about `.word` data that the game never reaches:
   - **B1:** jump-table data that comes after a `switch` that always returns.
   - **B2:** data that comes after a `return`, a jump to another function, or an unconditional `goto`.
   - **B3:** same as B2, but with a `nop` for alignment in between.

   The fix changes **only the comment**, from `/* TODO: .word ... */;` to `/* DATA: .word ... */;`. The code itself stays an empty `;`, so after building, the game comes out exactly the same.
4. **Anything that is not certain is left alone.** It is written to `skipped.tsv`, with its type, location, function name and reason.
5. **After every batch it recounts the colours** on a fresh copy of the database. If the red count went up, the batch is put back as it was.
6. **Writes the logs** in the folder `runs\<date>`:
   - `changes.tsv`: every change, the line before and after.
   - `batch_log.tsv`: every batch and the red count before and after it.
   - `breakdown.tsv`: instruction types and their counts.
   - `skipped.tsv`: the items that were not fixed and why.
   - `remaining_red.tsv`: the functions that are still red and why.
   - `REPORT.md`: a summary.
   - `fcg_config.json`: opens the map on the side copy.

## How to run
- **Easiest way:** double-click `RUN_REDFIX.bat`.
- **Or one command:**
  `python fcg_redfix.py`
- **To open the map on the fixed copy:**
  `pythonw ..\fcg_app.pyw --config runs\<date>\fcg_config.json`

## Options
- `--source`: the original code folder. The tool only reads it; the default is the Ratchet folder `BCES00301`.
- `--side`: path of the side copy. If it does not exist, the tool creates it.
- `--dry-run`: analyses and writes the reports only, with no changes.
- `--in-place`: changes the original directly. **Do not use it.**

## Honest note
This fix does not translate any new instructions. All it does is prove that these are data that is never executed, and mark them as such. Functions that stay red need someone to look at them by eye; their reasons are in `remaining_red.tsv`. The tool's texts and logs are in English.
