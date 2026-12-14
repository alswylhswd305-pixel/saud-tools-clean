# Toolchain versions used for rc1

Read on the author's machine on 2026-12-14 (Kuwait time, UTC+3) with read-only `--version` queries and the CMake cache of the
wws1 build tree (`inf2\wws1\bld\CMakeCache.txt`). Nothing was installed or changed.

| Tool | Version | Where the build scripts take it from |
|---|---|---|
| clang-cl | 23.1.4, LLVM commit `7a941dfb2877a0b8cf30323fefa85ad019e0b0f5`, target x86_64-pc-windows-msvc | portable `clang+llvm-23.1.4-x86_64-pc-windows-msvc` |
| lld-link | LLD 23.1.4, same LLVM commit | same portable LLVM folder |
| CMake | 4.4.4 | `CMAKE_COMMAND` in the wws1 CMake cache; the bundled CMake folder that `build_wws1.bat` puts on `PATH` |
| Ninja | 1.13.2.git.kitware.jobserver-pipe-1 | `CMAKE_MAKE_PROGRAM` in the wws1 CMake cache |
| Python | 3.12.10 | `Python312` |
| MSVC Build Tools | 14.44.35207 (Visual Studio 2022 Build Tools, `vcvars64.bat`) | headers and libraries |
| Windows SDK | 10.0.26100.0 | headers and libraries |
| CMake generator | Ninja, `CMAKE_BUILD_TYPE=Release`, `CMAKE_C_COMPILER=clang-cl` | wws1 CMake cache |

## ps3recomp

| Item | Value |
|---|---|
| Checkout | the author's `ps3recomp` folder inside "ps3recomp-v020-test" (a git checkout) |
| HEAD | `e85647a33ce5f9391788f0e3f52ab395a7fe6a89` (2026-11-22 10:22:14 -0800, that is 2026-11-22 21:22 Kuwait time) |
| Describe | `v0.20.0-2-ge85647a` ("Merge pull request #847 from sp00nznet/fix/843-restore-lost-merges") |
| Local changes | 120 modified entries in that checkout, including `tools/ppu_lifter.py` (43 lines added, 7 removed against HEAD) and `tools/spu_lifter.py` (10 lines added) |
| Licence | MIT (Ned Heller / sp00nznet), see `runtime_layer/THIRD_PARTY_NOTICE.md` |

A second folder, "ps3recomp-v0.20.0-fresh", is an extracted archive without git metadata and was not used for this record.

The local changes to the lifters are **not** published here: they are part of the ps3recomp checkout, and a rebuild from the plain
upstream commit may lift differently. This is listed as a gap in `../BUILD_RC1.md`.
