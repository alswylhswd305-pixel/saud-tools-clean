# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
"""add_headers.py -- put the SPDX license header (no personal name) in the main hub source files (root only). Backs up each changed file to
hub_cache/header_backup/ first. Prints a JSON report."""
import json, os, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SPDX1 = "SPDX-License-Identifier: AGPL-3.0-or-later"
SEE = "See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root."
HEADER = {
    ".py": ["# " + SPDX1, "# " + SEE],
    ".pyw": ["# " + SPDX1, "# " + SEE],
    ".bat": ["REM " + SPDX1, "REM " + SEE],
    ".html": ["<!-- " + SPDX1 + " -->", "<!-- " + SEE + " -->"],
}
rep = {}
bk = os.path.join(HERE, "hub_cache", "header_backup"); os.makedirs(bk, exist_ok=True)
for n in sorted(os.listdir(HERE)):
    p = os.path.join(HERE, n); ext = os.path.splitext(n)[1].lower()
    if not os.path.isfile(p) or ext not in HEADER:
        continue
    raw = open(p, "rb").read(); bom = raw.startswith(b"\xef\xbb\xbf")
    t = (raw[3:] if bom else raw).decode("utf-8"); nl = "\r\n" if "\r\n" in t else "\n"
    if SPDX1 in t and SEE in t:
        rep[n] = "already"; continue
    L = t.split(nl)
    if ext in (".py", ".pyw"):
        i = 1 if L and L[0].startswith("#!") else 0
        if len(L) > i and "coding" in L[i] and L[i].startswith("#"): i += 1
    elif ext == ".bat":
        i = 1 if L and L[0].strip().lower().startswith("@echo off") else 0
    else:
        i = 1 if L and L[0].lower().startswith("<!doctype") else 0
    L[i:i] = HEADER[ext]
    data = nl.join(L).encode("utf-8")
    if bom: data = b"\xef\xbb\xbf" + data
    if not os.path.exists(os.path.join(bk, n)):
        shutil.copy2(p, os.path.join(bk, n))
    open(p, "wb").write(data)
    rep[n] = "added"
print(json.dumps(rep, indent=1))