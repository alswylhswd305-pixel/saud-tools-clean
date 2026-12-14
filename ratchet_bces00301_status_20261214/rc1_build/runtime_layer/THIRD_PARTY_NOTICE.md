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

Not published, because their origin could not be verified: `saud_spu_channels.c` and `saud_lv2_register.c` (see `MANIFEST.json` for what they replaced).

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

