# Third-party notices

SAUD PS3 Forge copies **no third-party source code**. It calls the tools below
from their own install folders (paths set in `config.toml` (see `config.example.toml`)). Zero GPL code is used.

| Component | Version | Licence | Copyright | How it is used |
|---|---|---|---|---|
| CellScope | 0.5.1 | MIT | Copyright (c) 2026 FL4R3 (Sean Hill) | Imported as a Python library from its own folder (`cellscope.analyze`) |
| Ghidra | 12.2 | Apache-2.0 | National Security Agency and Ghidra contributors | Run as an external program (`support/analyzeHeadless.bat`) |
| bethington/ghidra-mcp | 7.1.0 | Apache-2.0 | bethington and contributors | Optional: HTTP calls to its local server at 127.0.0.1:8089 only when the user enables the proxy |
| Python `mcp` SDK | 1.30.0 | MIT | Anthropic, PBC | **Not used.** `forge/mcp_server.py` is pure Python standard library |

The two Ghidra scripts in `forge/ghidra_scripts/` (`SaudDecompC.java`,
`SaudJumpTables.java`) are original work by Saud Hamad Alsuwailih; they only
call the public Ghidra scripting API (Apache-2.0).

## MIT licence text (CellScope)

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions: The above copyright notice and this
permission notice shall be included in all copies or substantial portions of the
Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

## Apache-2.0 (Ghidra, ghidra-mcp)

Licensed under the Apache License, Version 2.0. You may obtain a copy of the
License at http://www.apache.org/licenses/LICENSE-2.0. Distributed on an "AS IS"
BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
