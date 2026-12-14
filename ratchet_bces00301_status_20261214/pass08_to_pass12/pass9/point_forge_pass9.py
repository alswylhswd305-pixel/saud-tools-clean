# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 9 (2026-12-14, Claude): point the STAGED forge config (side folder) at the pass-9 classification. Backs the config up
# first to config_push3.toml.bak_20261214_pass8 (refuses to overwrite a backup); changes only the attempts list (adds the
# pass-9 run-3 attempts file), one comment line and the classification path.
import hashlib, os, shutil

SIDE = os.path.expandvars(r"%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213")
CFG = os.path.join(SIDE, "forge_staged", "config_push3.toml")
BK = CFG + ".bak_20261214_pass8"
A12 = os.path.join(SIDE, "pass9", "engine_r3", "out", "p12_attempts_20261214_151019.jsonl")
C8 = os.path.join(SIDE, "pass8", "classify", "yellow_classification.json")
C9 = os.path.join(SIDE, "pass9", "classify", "yellow_classification.json")
assert os.path.exists(A12) and os.path.exists(C9)
h = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest().upper()
assert not os.path.exists(BK), "backup exists"
shutil.copy2(CFG, BK)
assert h(BK) == h(CFG)
s = open(CFG, encoding="utf-8").read()
last_att = os.path.join(SIDE, "pass8", "engine", "out", "p11_attempts_20261214_135644.jsonl")
o1 = "'" + last_att + "']"
n1 = "'" + last_att + "', '" + A12 + "']"
o2 = "classification = '" + C8 + "'"
n2 = ("# pass 9 (2026-12-14, goal: 0 yellow, proven methods only): classification from the pass-9 run-3 side map "
      "(P12 rules) + the proven interior labels (interior_label=True, counted APART, never as green); the pass-8 profile is kept in "
      "config_push3.toml.bak_20261214_pass8\n"
      "classification = '" + C9 + "'")
for o, n in ((o1, n1), (o2, n2)):
    assert s.count(o) == 1, o[:80]
    s = s.replace(o, n)
open(CFG, "w", encoding="utf-8").write(s)
print("backup", BK, h(BK)[:16], "-> config", h(CFG)[:16])
