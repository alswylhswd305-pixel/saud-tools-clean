# Notice

Copyright (c) 2026 Saud Hamad Alsuwailih (Kuwait)

Please credit the original author when you use, share, modify, or write about this work.

## What this covers

This notice applies to the original tools, scripts and documentation written by the copyright holder and collected in this repository (`saud-tools-clean`): the SAUD Hub (`saud_hub/`), the Physics Inspector, the Radar and mesh checker (`radar/`), the Audio Tool (`audio_tool/`), the Strategic Engine (`strategic_engine/`), the Hermes memory scripts (`hermes_memory/`), `sf_explorer.py`, `sf_devmem.py`, and the reports in `reports/`, as listed in the root README.

That work is offered under the GNU Affero General Public License, version 3 or later (see LICENSE), or under a separate commercial licence from the copyright holder (see COMMERCIAL-LICENSE.md).

These files license only that work. They do not license third-party code or any game files.

## Third-party software and materials

### ps3recomp

ps3recomp is MIT-licensed by its own authors (Ned Heller / sp00nznet). Its MIT copyright and permission notice must be kept in all copies or substantial portions of that software. Its code is not relicensed under AGPL, and it is not licensed under any commercial licence from the copyright holder.

`saud_hub/spureplay/spu_replay_main.c` is original code. It `#include`s ps3recomp's `spu_interp.c` when it is built; that file is not included in this repository and stays under ps3recomp's MIT licence.

The syscall number-to-name table in `saud_hub/fcg_engine.py` (165 entries, "LV2 syscall numbers -> names") was generated from ps3recomp's `runtime/syscalls/lv2_syscall_table.h`. It is used under the MIT licence, Copyright (c) 2026 Ned Heller / sp00nznet, whose notice is reproduced below.

The MIT licence text, as published by the authors, is:

```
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
```

### Game files, data and trademarks

Game files, assets, data and trademarks (including, among others, material related to Dynasty Warriors: Strikeforce, Warriors Orochi 3 Ultimate, and inFamous) belong to their respective owners, such as Koei Tecmo, Sony, and Sucker Punch Productions. They are not included in this work and are not licensed by these files. Anyone using the tools must supply their own legally obtained game files.

### RPCS3

No RPCS3 code, and no GPL-licensed code from RPCS3, is included in this work.

## ps3recomp file formats targeted by the v1.0.0 static tools

`python -m forge export-functions` writes JSON in the input formats read by ps3recomp's `tools/ppu_lifter.py`
(`--functions` list of `{"start","end"}` and `--names` map). Only the file formats are targeted; no ps3recomp code is
copied into this repository. ps3recomp is MIT-licensed, Copyright (c) 2026 Ned Heller / sp00nznet (notice above).
These v1.0.0 additions are by Saud Hamad Alsuwaileh.
