# Third-party notice: ps3recomp (MIT)

Three files in `src/` are **modified copies of files from ps3recomp** (https://github.com/sp00nznet/ps3recomp, MIT licence) with the
author's changes. They keep their original header comment and stay under ps3recomp's MIT licence, which is reproduced below as it
requires. The repository's AGPL and commercial licences cover only the author's own original work.

| File here | Derived from (ps3recomp) |
|---|---|
| `src/saud_cellAudio.c` | `libs/audio/cellAudio.c` |
| `src/saud_rsx_commands.c` | `libs/video/rsx_commands.c` |
| `src/saud_rsx_d3d12_backend.c` | `libs/video/rsx_d3d12_backend.c` |

`src/saud_fps_system.c`, `src/saud_fps_system.h` and `src/saud_hangdump.c` are the author's own code (their headers say "clean-room" /
"own code, no RPCS3/GPL code"); `saud_fps_system.*` is marked MIT in its header and was never wired into a game build.

`saud_spu_channels.c` and `saud_lv2_register.c` are modified copies of ps3recomp (MIT, (c) Ned Heller / sp00nznet) `runtime/spu/spu_channels.c` and `runtime/syscalls/lv2_register.c`, with SAUD changes. If uploaded, they must keep the ps3recomp MIT copyright and license notice. They are not uploaded yet (see `MANIFEST.json` for what they replaced).

## Also modified ps3recomp files: `../sfauto/`

The files in `../sfauto/` are modified copies of ps3recomp files too, except the three marked as the author's own code. They keep their original
header comments and stay under the MIT licence below.

| File here | Derived from (ps3recomp) |
|---|---|
| `../sfauto/fixG2_lwcond2/src/ppu_sysprx.cpp` | `runtime/ppu/ppu_sysprx.cpp` |
| `../sfauto/fix1797/src/cellSpurs.c` | `libs/spurs/cellSpurs.c` |
| `../sfauto/fix1797/src/spu_workload.c` | `runtime/spu/spu_workload.c` |
| `../sfauto/fixN13_flipcatch/src/cellGcmSys.c` | `libs/video/cellGcmSys.c` |
| `../sfauto/fixG1_voicedefault/src/cellAtrac.c` | `libs/codec/cellAtrac.c` |
| `../sfauto/fix1806/src/rsx_commands.c` | `libs/video/rsx_commands.c` |
| `../sfauto/fix1799_combo/src/rsx_vp_decompiler.c`, `.h` | `libs/video/rsx_vp_decompiler.c`, `.h` |
| `../sfauto/fixN21_sdl3pad/src/cellPad.c` | `libs/input/cellPad.c` |

The author's own code in `../sfauto/`: `fixG2_lwcond2/src/ppu_lwcond_1801.inc`, `fixN60_async_pso/src/sf_pso_library.c`, `sf_pso_library.h`.
The two `rsx_census_hook.inc` copies are a log-only census written for this project (no upstream file).

## ps3recomp licence text

MIT License

Copyright (c) 2026 Ned Heller / sp00nznet

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

