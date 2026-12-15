# How rc1 was built (Ratchet & Clank BCES00301)

Status date: 2026-12-14 (Kuwait time, UTC+3). Everything below is taken from the author's real build scripts, which are published in
`rc1_build/` (paths made portable). **Nothing here has been re-run end to end from this repository**, and the repository alone cannot
rebuild rc1: the lifted game code, the objects and the game are deliberately not published (section 7). Where something could not be
verified it is written as a **gap**. No command is invented.

## 1. The artefact

| Item | Value |
|---|---|
| File | `SAUD_PS3_BCES00301_rc1.exe` (not published) |
| Built | 2026-12-13 07:57 (compiles finished 07:57:14 and 07:57:21, link 07:57:53 to 07:57:54), by `rc1_build/release_candidate/tools/rc_orchestrate.ps1` |
| Size | 139326464 bytes |
| SHA-256 | `75138C6A73B4D18EA5A0494C9E7F0F7E3C2A749837B1574B20A6B9575ECC67CA` |
| Fallback used | no (the orchestrator would copy the older g18471 exe if a compile or the link failed; it did not) |
| First 10-minute run | 602 s, 284 samples, title FPS average 79.22 (min 21.65, max 83), alive at the end, 0 not-responding samples (`rc_summary.json`) |

rc1 is a **side link**: the existing objects of the earlier build "g18471" (a Release exe, 2026-12-11) re-linked with **two recompiled
copies** of lifted source files (`ppu_recomp_000.cpp`, `ppu_recomp_002.cpp`) that carry a run-time water switch. No game logic was changed
beyond that switch. With `SAUD_NO_WATER=0` the behaviour equals g18471.

## 2. Toolchain (as recorded in the scripts)

| Tool | Version / location (from the scripts) |
|---|---|
| Visual Studio 2022 Build Tools | `vcvars64.bat` from `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`; MSVC 14.44.35207 and Windows SDK 10.0.26100.0 (the versions the author's installation had) |
| Compiler and linker | `clang-cl.exe` and `lld-link.exe` from the portable LLVM **clang+llvm-23.1.4-x86_64-pc-windows-msvc** |
| CMake and Ninja | a bundled CMake 4.4.4 and Ninja 1.13.2.git.kitware.jobserver-pipe-1 (the scripts put them on `PATH`; versions read from the wws1 CMake cache and `--version`, see `rc1_build/TOOLCHAIN_VERSIONS.md`) |
| Python | 3.12.10 (`Python312`) |
| ps3recomp | an MIT-licensed git checkout named "ps3recomp" inside "ps3recomp-v020-test" (`-DPS3RECOMP_DIR`): HEAD `e85647a33ce5f9391788f0e3f52ab395a7fe6a89` (`v0.20.0-2-ge85647a`), with 120 locally modified entries, including `tools/ppu_lifter.py` and `tools/spu_lifter.py` (see `rc1_build/TOOLCHAIN_VERSIONS.md`). |

## 3. Layers, from the bottom up

**Stage A. Base project (not published).** The SAUD AutoConverter lifts the EBOOT into `BCES00301\project\recompiled\ppu_recomp_NNN.cpp`
(lifted game code: **excluded**) and writes a CMake project. The published copy of that project is `rc1_build/inf2_wws1/project/`
(`CMakeLists.txt`, `main.cpp`, the HLE `.inc` files, `saud_runtime_layer.cmake`).
The AutoConverter package and the commands it ran for BCES00301 are now in `rc1_build/autoconv/` (see its README). The lifter itself is ps3recomp's `ppu_lifter.py`, which is not copied here.

**Stage B. Runtime-layer objects.** `rc1_build/inf2_wws1/build_rl_objs.ps1` compiles the patched runtime sources into `rl_objs` with the flags
and includes of the original ninja rules, as listed in `rc1_build/runtime_layer/MANIFEST.json`. The sources published are in
`rc1_build/runtime_layer/src/`. **Gap:** the script also compiles sources from the author's `sfauto\fix*\src` folders (for example
`fixG2_lwcond2`, `fix1797`, `fixN60_async_pso`) and from two runtime files (`saud_spu_channels.c`, `saud_lv2_register.c`), which are modified copies of ps3recomp (MIT, (c) Ned Heller / sp00nznet) `runtime/spu/spu_channels.c` and `runtime/syscalls/lv2_register.c`, with SAUD changes. The `sfauto\fix*` sources are now in `rc1_build/sfauto/` (see its README). `saud_spu_channels.c` and `saud_lv2_register.c` are not uploaded yet.

**Stage C. Full build tree (wws1).** `rc1_build/inf2_wws1/build_wws1.bat`: vcvars64, then
`cmake -S <inf2\wws1\project> -B <inf2\wws1\bld> -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl
-DPS3RECOMP_DIR=<ps3recomp> -DRECOMP_DIR=<project\recompiled> -DSPU_DIR=<inf2\wws1\spu> -DPython3_EXECUTABLE=<Python312>` and
`cmake --build <bld> -j 20`. `build_wws3.bat` is the incremental rebuild of the same tree. The SPU images in `SPU_DIR` are copies of the
project's SPU output (**gap:** how they were produced is not in this repository).

**Stage D. Side exes from the build tree (cl1).** `rc1_build/cl1/build_side.bat TAG ...` runs `side_link.py` (see its docstring): it reads
`build.ninja` of the wws1 tree read-only, compiles each replacement source (`--add SRC@LIKE`) with the flags ninja uses for the file it
replaces, and links all objects (minus `--drop`) into a new exe. The `cl1*_add.txt` files are the add lists; `cl1l_add.txt` shows the exact
command and the 31 dropped objects. The "hit counter" copies of `ppu_recomp_NNN.cpp` come from `tools/make_hits_copy.py` (adds one
`SAUD_HIT(0x...)` line per function; the copies are generated, not published).

**Stage E. g18471.** `rc1_build/ratchet_build_20261211/link_side.bat` runs `lld-link /nologo @link.rsp /out:...g18471.exe /version:0.0
/machine:x64 /INCREMENTAL:NO /subsystem:console /MAP:... /order:@saud_link_order.txt`. `link.rsp` lists 126 objects, most of them in the
`cl1\bld_cl1l` tree of stage D. `saud_link_order.txt.gz` (in `rc1_build/inf2_wws1/project/`, 105854 bytes) is the symbol order file.

**Stage F. rc1.** In `rc1_build/release_candidate/tools/`:

1. `make_rc_src.py` reads the two hit-counter copies `ppu_recomp_000.cpp` (36888200 bytes, SHA-256 `b1aad2a544e4c5f555afe62d51e7e262e501d7a98a20712bcfdbe3cf553fbd2a`) and `ppu_recomp_002.cpp`
   (36426604 bytes, SHA-256 `cf6f1db5601094dc4d40af6768eb206b65d72da297a9c5d9d6552a62e6364c7a`; same values in `rc_src_report.json`), adds a small helper after the last `#include`, and
   inserts one line at the top of four functions: `if (saud_rc_water_off(BIT)) return;` (a plain return, frame untouched).
2. `compile_000.bat` and `compile_002.bat` (started through `run_compile_NNN.bat`, which writes `obj\compile_NNN.log`): vcvars64, then
   `clang-cl.exe /nologo -I<cl1\src> -I<project\recompiled> -I<ps3recomp>\include -I<ps3recomp>\runtime\{ppu,spu,memory,syscalls,platform}
   -I<ps3recomp>\libs\video -I<inf2\wws1\project> /DWIN32 /D_WINDOWS /EHsc /O2 /Ob2 /DNDEBUG -std:c++20 -MD -Wall -Wextra
   -Wno-unused-parameter -fno-strict-aliasing -fwrapv -msse4.1 /w /bigobj /Fo<obj>\ppu_recomp_NNN.cpp.obj -c -- <src>\ppu_recomp_NNN.cpp`.
3. `link_rc.bat`: `lld-link.exe /nologo @link_rc.rsp /out:SAUD_PS3_BCES00301_rc1.exe /version:0.0 /machine:x64 /INCREMENTAL:NO
   /subsystem:console /MAP:...rc1.map /order:@<inf2\wws1\project>\saud_link_order.txt`. `link_rc.rsp` is identical to g18471's `link.rsp` except
   for the two lines for `ppu_recomp_000.cpp.obj` and `ppu_recomp_002.cpp.obj`, which point at the new objects.
4. `rc_orchestrate.ps1` waits for both compiles (EXIT 0), links, falls back to the g18471 exe on failure, writes `rc_summary.json` and then
   launches rc1 for a 10-minute telemetry run.

## 4. The water switch (`SAUD_NO_WATER`)

A bit mask read once from the environment (decimal or `0x` form; unset or 0 = original behaviour):

| Bit | Function skipped at entry (plain return) |
|---|---|
| 1 | `0x001B5100` `platform_set_water` (called by the Lua binder 0x1DC370) |
| 2 | `0x001C4188` `hero_force_underwater_fx` (called by the Lua binder 0x1EB6A0) |
| 4 | `0x004B0AA0` `WaterUpdate` marker/wait routine (called by 0x371EE0) |
| 8 | `0x004EE1D8` `igCaustics` marker/wait routine (called by 0x371EE0) |

rc1 is run with `SAUD_NO_WATER=0` ("faithful to the original game"). This switch is not the water fix. A later blend-colour fix was applied in a side build: water gone per the owner's play test at 16:57 on 2026-12-14; slight residual glow remains; not yet verified against RPCS3 (see `CLAUDE_FINDINGS_20261214_1647.md`, section 1).

## 5. Run-time environment of the measured rc1 (`PLAY_release_candidate.bat`)

| Variable | Value | Meaning (from the script comments and the run log) |
|---|---|---|
| `SF_HIDPI` | 1 | per-monitor DPI-aware, borderless window at monitor size |
| `SF_RENDER_SCALE` | 3 | the 1280x720 guest image is rendered natively at 3840x2160 |
| `D3D12_VSYNC` | 0 | tearing allowed (no vsync) |
| `FPS_CAP` | 0 | frame pacing off |
| `PS3_ASYNC_SHADERS` | 0 | shaders compiled synchronously |
| `SAUD_NO_WATER` | 0 | water switch off (see section 4) |
| `SAUD_DISPLAY_MODE` | 1 | display mode (value as used in rc1) |
| `SAUD_FPS_HUD` | 1 | FPS in the window title |
| `SAUD_SETTINGS_OFF` | 1 | a saved settings ini cannot override these values |
| `SF_ANISO` | 16 | anisotropic filtering level |
| `PS3_VFS_ROOT` | game folder | your own extracted game folder (the PS3_GAME tree) |
| `PS3_SAVEDATA_DIR`, `PS3_HDD0_ROOT`, `PS3_HDD1_ROOT`, `PS3_GAMEDATA_ROOT` | side folders | a sandbox, so the real saves are never touched |
| `SF_SHADERCACHE_DIR` | side folder | the shader cache (not published) |
| `PS3_TITLE` | text | window title |

The exe is started in the sandbox folder with the path of your own `EBOOT.elf` as its only argument. Frame generation is off (`SAUD_FG_TARGET` unset).

## 6. Notes on a rebuild

1. Everything is built into new side folders; nothing in an existing build tree is edited.
2. Do not copy any binary from anyone: rebuild from your own game copy.
3. The runtime-layer sources are modified copies of MIT-licensed ps3recomp files (see `rc1_build/runtime_layer/THIRD_PARTY_NOTICE.md`).

## 7. Not published, and why

| What | Why |
|---|---|
| `ppu_recomp_NNN.cpp` and the hit-counter copies, any `.obj`, `.lib`, `.exe`, `.map` | lifted or compiled game code |
| the generated `cl1\src` copies of ps3recomp files | origin could not be verified as free of third-party code |
| Shader cache, saves, game files | game data |
| Working chat logs | private |

## 8. Gaps (honest list)

1. The AutoConverter package and its BCES00301 commands are now in `rc1_build/autoconv/`, but the package was not run from this repository. Still missing: the lifter itself (ps3recomp `tools/ppu_lifter.py`, MIT, not copied) and its local modifications in the author's checkout, the runtime layer and HLE pack folders the converter expects as siblings, and the lifted output (game code, never published).
2. The `sfauto\fix*` sources needed by `build_rl_objs.ps1` are now in `rc1_build/sfauto/`. Still missing: `saud_spu_channels.c` and `saud_lv2_register.c` (modified ps3recomp files under MIT, not uploaded yet), the LGPL ATRAC3 decoder that `cellAtrac.c` includes, and SDL3.
3. The `g18471` base objects: only the link recipe and the object list are here, not the compile of every object (stage C/D give the method).
4. Toolchain versions are now recorded in `rc1_build/TOOLCHAIN_VERSIONS.md` (CMake 4.4.4, Ninja 1.13.2, ps3recomp `e85647a`, LLVM 23.1.4, MSVC 14.44.35207, SDK 10.0.26100.0, Python 3.12.10). Still open: the 120 local modifications of the author's ps3recomp checkout are not published.
5. The PS3 game layout (`PS3_VFS_ROOT`) and the SPU image folder.
6. The rebuild was never reproduced on a clean machine.
