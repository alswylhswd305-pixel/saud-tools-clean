# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE, NOTICE and COMMERCIAL-LICENSE.md in the repository root.
# Pass 10 (2026-12-14, Claude): point the STAGED forge config (side folder) at the pass-10 classification. Backs the config
# up first to config_push3.toml.bak_20261214_pass9 (refuses to overwrite a backup); changes only the attempts list (adds the
# pass-10 attempts file), one comment line and the classification path.
import glob, hashlib, os, shutil

SIDE = os.path.expandvars(r"%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213")
CFG = os.path.join(SIDE, "forge_staged", "config_push3.toml")
BK = CFG + ".bak_20261214_pass9"
A13 = glob.glob(os.path.join(SIDE, "pass10", "engine", "out", "p13_attempts_*.jsonl"))
assert len(A13) == 1, A13
A13 = A13[0]
A12 = os.path.join(SIDE, "pass9", "engine_r3", "out", "p12_attempts_20261214_151019.jsonl")
C9 = os.path.join(SIDE, "pass9", "classify", "yellow_classification.json")
C10 = os.path.join(SIDE, "pass10", "classify", "yellow_classification.json")
assert os.path.exists(C10)
h = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest().upper()
assert not os.path.exists(BK), "backup exists"
shutil.copy2(CFG, BK)
assert h(BK) == h(CFG)
s = open(CFG, encoding="utf-8").read()
o1 = "'" + A12 + "']"
n1 = "'" + A12 + "', '" + A13 + "']"
o2 = "classification = '" + C9 + "'"
n2 = ("# pass 10 (2026-12-14, Saud: attempt the 3 last yellow rows, proven methods only): classification from the pass-10 side map "
      "(pass-9 rules + P13_ILL0) + the re-proven interior labels; the pass-9 profile is kept in config_push3.toml.bak_20261214_pass9\n"
      "classification = '" + C10 + "'")
for o, n in ((o1, n1), (o2, n2)):
    assert s.count(o) == 1, o[:80]
    s = s.replace(o, n)
open(CFG, "w", encoding="utf-8").write(s)
print("backup", BK, h(BK)[:16], "-> config", h(CFG)[:16])
