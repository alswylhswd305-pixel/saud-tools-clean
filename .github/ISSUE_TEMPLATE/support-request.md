---
name: PS3 recompilation support request
about: Ask for help with a PS3 game analysis or recompilation step using saud-tools-clean
title: "[Support] <Game> <Title ID>: <short problem>"
labels: support
---

<!--
Copyright (C) 2026 Saud Hamad Alsuwaileh (Kuwait)
SPDX-License-Identifier: AGPL-3.0-or-later

Before opening: run  python -m forge doctor --runtime-log stderr.txt  from the saud_ps3_forge/ folder
and paste its output below. Do NOT upload game files, firmware, keys, or personal paths.
-->

### Game
<!-- Name + Title ID + region, e.g. Ratchet & Clank: Quest for Booty BCES00301 (EU), or BLUS30471 (US) -->


### saud-tools-clean version
<!-- Output of: git log --oneline -1 -->


### OS
<!-- Windows 11 / Ubuntu 24.04 / macOS -->


### Stage
<!-- One of: setup / bootstrap / audit / resolve-yellow / lift-check / spu-lift-check / nid-coverage / build / first-run / later -->


### What I ran
<!-- The exact command -->
```
```

### What happened
<!-- The exact error as text (not a photo) -->
```
```

### What I expected


### What I already tried


### Doctor report
<!-- Output of: python -m forge doctor --runtime-log stderr.txt -->
```
```

### SAUD_* / RECOMP_* variables set
<!-- Names only, or the "[2] Environment Variables" section of the Doctor Report (secrets are shown as <REDACTED>) -->


<!-- Reminder: Function coverage % is NOT the % of the game that is playable. -->
