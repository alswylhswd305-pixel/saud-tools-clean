# funcmap_bootstrapper

Clean-room PS3-accurate function-map bootstrapper by Saud Hamad Alsuwaileh. Standard library only.

```
python -m forge bootstrap-funcmap --elf EBOOT.elf --out runs/boot1
python -m funcmap_bootstrapper --elf EBOOT.elf --out runs/boot1
saud-ps3-forge bootstrap-funcmap --elf EBOOT.elf --out runs/boot1
```

## Evidence
| Provenance | Source |
|---|---|
| `opd` | `.opd` descriptors: compact 8-byte PS3 (u32 entry PC, u32 TOC) and 24-byte ELFv1 (3 x u64). Works without section headers by scanning non-executable PT_LOAD segments and the entry descriptor. Entry PC must be aligned and executable; TOC must not point into code. |
| `symtab` | `STT_FUNC` symbols; ELFv1 symbols that point at an `.opd` descriptor are resolved to the entry PC. |
| `bl_target` | direct calls `bl` / `bla` (opcode 18, LK=1), aligned executable targets only. |
| `prologue` | PPC64 prologues: `mflr r0`, `std r0, 16(r1)`, `std r0, 8(r1)`, `stdu r1, -N(r1)`. 32-bit `stwu r1, -N(r1)` / `stw r0, 4(r1)` are rejected and counted. |
| `ghidra` | optional Ghidra headless (`analyzeHeadless` or `analyzeHeadless.bat`), or an exported function list via `--ghidra-functions`. |

Jump-table targets from the repository's `jump-tables` tool (fallback: conservative `.rodata` run scan) are removed unless they are also `.opd` or symbol entries.

## Confidence
- high: `.opd` or symbol entry, or a `bl` target that also has a prologue or Ghidra evidence
- medium: `bl` target alone, Ghidra alone, or a strong prologue (score 4-5)
- low: weak prologue only (score 3)

## Output
`funcmap.json` (summary + rows, SAUD funcmap schema plus `provenance` and `confidence`), `functions.json` (ps3recomp `ppu_lifter --functions` list of `{"start","end"}`), `bootstrap_report.md`, `bootstrap_details.json`.

Every candidate is written as **yellow**. A bootstrap map is not a proof, and function coverage is not a playable percentage.
