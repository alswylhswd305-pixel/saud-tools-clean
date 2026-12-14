# sfauto fix sources used by the rc1 runtime layer

`../inf2_wws1/build_rl_objs.ps1` compiles the runtime-layer objects of rc1 partly from the author's `sfauto\fix*\src` folders.
The sources it names are copied here with the same folder names. Each file passed two checks before it was added:

1. **Licence and origin.** Most files are modified copies of ps3recomp files (MIT, https://github.com/sp00nznet/ps3recomp); they keep
   their original "ps3recomp" header and stay under the MIT licence, reproduced in `../runtime_layer/THIRD_PARTY_NOTICE.md`.
   `ppu_lwcond_1801.inc` and `sf_pso_library.c/.h` have no upstream file; their headers say they are the author's own work and not
   derived from RPCS3 or any GPL source. Comments that mention RPCS3 describe behaviour checked by running RPCS3 as a reference
   ("read-only semantics oracle"); no RPCS3 code is present.
2. **No game code.** No file contains lifted game instructions or address tables generated from the ELF. Names such as
   `func_0013CFA8` appear only inside comments that describe what a game function does. `spu_workload.c` calls the lifted SPURS
   policy entry `tsp_spu_func_00000A00` by name, the same external declaration that upstream ps3recomp uses; the lifted code itself
   is not here.

| File here | Compiled as | Upstream ps3recomp file | Changed lines vs upstream e85647a (ignoring CRLF) |
|---|---|---|---|
| `fixG2_lwcond2/src/ppu_sysprx.cpp` | `ppu_sysprx.obj` | `runtime/ppu/ppu_sysprx.cpp` | 51 |
| `fixG2_lwcond2/src/ppu_lwcond_1801.inc` | included by `ppu_sysprx.cpp` | none (own code) | - |
| `fix1797/src/cellSpurs.c` | `cellSpurs.obj` | `libs/spurs/cellSpurs.c` | 67 |
| `fix1797/src/spu_workload.c` | `spu_workload.obj` | `runtime/spu/spu_workload.c` | 237 |
| `fixN13_flipcatch/src/cellGcmSys.c` | `cellGcmSys.obj` | `libs/video/cellGcmSys.c` | 66 |
| `fixN13_flipcatch/src/rsx_census_hook.inc` | included by the commands source | none | - |
| `fixG1_voicedefault/src/cellAtrac.c` | `cellAtrac.obj` | `libs/codec/cellAtrac.c` | 365 |
| `fix1806/src/rsx_commands.c` | base of `saud_rsx_commands.c` (include dir `fix1806\src`) | `libs/video/rsx_commands.c` | 162 |
| `fix1806/src/rsx_census_hook.inc` | `#include "rsx_census_hook.inc"` in `saud_rsx_commands.c` (log-only census) | none | - |
| `fix1799_combo/src/rsx_vp_decompiler.c`, `.h` | `rsx_vp_decompiler.obj` | `libs/video/rsx_vp_decompiler.c`, `.h` | 24, 2 |
| `fixN60_async_pso/src/sf_pso_library.c`, `.h` | `sf_pso_library.obj` | none (own code) | - |
| `fixN21_sdl3pad/src/cellPad.c` | `cellPad.obj` (needs the SDL3 headers) | `libs/input/cellPad.c` | 144 |

The two `rsx_census_hook.inc` copies are identical (SHA-256 `1e8b4f072356d61ae12c03c87155ffb6a1add3afb9588f89a903730dd36cfe0a`).

## Change for publication

`fixG2_lwcond2/src/ppu_sysprx.cpp` had two `#include` lines with an absolute local path into the ps3recomp checkout
(`runtime/platform/win32_compat.h` and `runtime/memory/vm.h`). They are replaced by the relative includes that upstream ps3recomp uses ("`../platform/win32_compat.h`", "`../memory/vm.h`"). This file is compiled from the sfauto folder, so those relative names resolve only if an include directory makes them resolve (for example a side copy placed in ps3recomp runtime/ppu, where upstream keeps the file). Adjust your include paths; the code itself is unchanged. Nothing else was changed.

## Still not published

* `saud_spu_channels.c` and `saud_lv2_register.c`: their origin could not be verified as free of third-party code (unchanged decision).
* The ATRAC3 decoder under `third_party/at3_standalone` that `cellAtrac.c` includes: LGPL-2.1-or-later component, kept separate and not copied here.
* SDL3 (zlib licence): an external dependency, not copied here.
* Objects, libraries and executables.

None of these files was compiled from this repository.
