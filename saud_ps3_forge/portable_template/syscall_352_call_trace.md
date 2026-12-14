SPDX-License-Identifier: AGPL-3.0-or-later (see the repository LICENSE)

# Syscall 352 / 348 static call trace (sys_memory_*) - verified findings only

Generated read-only on 2026-12-13 (Asia/Kuwait) by one Python script (python -B). No original file was modified; this is the only file written.

**IMPORTANT about issue sp00nznet/ps3recomp#876:** that issue was filed for **Dynasty Warriors: Strikeforce (BLUS30471)**, not Ratchet & Clank (BCES00301). Both games are analysed below; the RPCS3 log available on disk is for Ratchet only.

Heuristics used (stated so nothing is overclaimed): the syscall number is the nearest preceding `li/lis/ori` write to r11 within 12 instructions in straight-line code (scan stops at any branch or earlier sc). "Literal-immediate guess" for r3/r4/r5 uses the same method before the call; "?" means no literal could be proven (value computed at runtime or loaded from memory). A caller is a direct `bl`/`b` to the enclosing function start; indirect calls through function pointers/OPD tables are NOT seen.

## Input fingerprints

- `%SAUD_WORK_DIR%\ratchet_fixall_20261211\jt\elf_copy\EBOOT_copy.elf` sha256 `4d35a01d5154d2ca301b813bf293965f96e44e0f964a67a0496b0256c1bf04f1`
- `%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213\pass2\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json` sha256 `03e086dee90240d470f8f784892b25d85007b74481b6953c9dea2cd077b2bb1c`
- `%SAUD_CODEX_DIR%\2026-10-28\task\strikeforce_elf_probe\EBOOT.elf` sha256 `003aa122f6f7ea7b43880a4b2a4f23209382ce2045d9d629ef8a89a34fcccec0`
- `%SAUD_WORK_DIR%\saud_ps3_forge\SAUD_Sword_Unified_20261211\hub_cache\BLUS30471\funcmap_result.json` sha256 `6399fae8d24d6515099d8ba9135c25d1e8837a558bb6ed7200d6e493f0cab108`
- `%SAUD_WORK_DIR%\saud_ps3_forge\side_split_20261213\salem_out\RPCS3_water_fix_test_full.log` sha256 `da9a5e9bf4c0c1fccf1f7426cff37c8ccd7e65f4f7d76e09376c598633f9e884`

## Part 1 - PROVEN STATICALLY from ELF bytes + funcmaps

### BCES00301 - Ratchet & Clank: Quest for Booty (ELF + funcmap)

- ELF: `%SAUD_WORK_DIR%\ratchet_fixall_20261211\jt\elf_copy\EBOOT_copy.elf`
- Funcmap: `%SAUD_WORK_DIR%\saud_ps3_forge\side_claude_yellow_20261213\pass2\engine\og\BCES00301_c7ac8b\funcmap_result_SIDE.json` (SAUD Function Identity Map v2.2, total=26964 green=25967 yellow=997 red=0, 31976 rows)
- ELF entry: `0x00805AB8`; executable PT_LOAD segments (vaddr, filesz): 0x10000 / 8193736
- Instruction words scanned: 2048434. Total `sc` (0x44000002) instructions: **604**; with r11 resolved by the 12-instruction look-back: 531; unresolved: 73.

Syscall-number histogram (resolved only): 43 x4, 44 x22, 47 x17, 48 x1, 88 x6, 100 x15, 101 x42, 102 x119, 103 x6, 104 x108, 105 x8, 106 x7, 107 x5, 108 x8, 128 x1, 129 x1, 130 x1, 134 x2, 135 x2, 136 x2, 137 x2, 138 x2, 141 x43, 144 x4, 145 x4, 151 x2, 152 x1, 153 x4, 154 x2, 160 x1, 163 x1, 169 x1, 170 x1, 172 x1, 173 x1, 174 x1, 175 x1, 177 x1, 181 x1, 182 x13, 190 x1, 330 x1, 341 x4, 342 x9, 348 x1, 351 x10, 352 x4, 387 x1, 402 x1, 403 x12, 802 x1, 803 x1, 805 x2, 806 x3, 807 x3, 808 x1, 809 x1, 810 x1, 811 x1, 812 x1, 813 x1, 814 x1, 817 x1, 831 x2, 832 x2, 834 x1

Counts of sc sites by r11 number in 341..356 (all resolved sites): 341 x4, 342 x9, 348 x1, 351 x10, 352 x4

**sys_memory range 348..356 sc sites found: 15**

#### sc at `0x0036F270` -> r11 = 352 (0x160) [sys_memory_get_user_memory_size (task-stated; matches RPCS3 log)]

- r11 setter instruction(s) found (address: raw word): `0x0036F26C: 0x39600160`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7C9B2378`, `0x38610070`, `0x39600160`
- Enclosing funcmap row: `0x0036F248..0x0036F308` name=`cfg3_calls5_ind0_sc1_jt0_0036F248` state=`green` why='SIDE GREEN 2026-12-13 push2 (cfg3_sc) - needs Saud review before merge' hint="mem_get_36F248 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **0**

#### sc at `0x0049362C` -> r11 = 352 (0x160) [sys_memory_get_user_memory_size (task-stated; matches RPCS3 log)]

- r11 setter instruction(s) found (address: raw word): `0x00493624: 0x39600160`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3B210070`, `0x39600160`, `0x7F23CB78`
- Enclosing funcmap row: `0x004935D8..0x0049378C` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_address_4935D8 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x004043C8` (bl) in `0x00404390..0x00404540`  [yellow]; literal-immediate guess before call: r3=? r4=0x1 r5=?; callers of that function: 1
      - `0x00283F2C` (bl) in function starting `0x00283E78`

#### sc at `0x0049372C` -> r11 = 352 (0x160) [sys_memory_get_user_memory_size (task-stated; matches RPCS3 log)]

- r11 setter instruction(s) found (address: raw word): `0x00493714: 0x39600160`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=0xFFFFFFFF r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x935D0004`, `0x939D0008`, `0x939D000C`
- Enclosing funcmap row: `0x004935D8..0x0049378C` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_address_4935D8 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x004043C8` (bl) in `0x00404390..0x00404540`  [yellow]; literal-immediate guess before call: r3=? r4=0x1 r5=?; callers of that function: 1
      - `0x00283F2C` (bl) in function starting `0x00283E78`

#### sc at `0x006C80F0` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C80E0: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x91810388`, `0x7C0802A6`, `0xF8010390`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C8158` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C814C: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3960015F`, `0x3863FFFF`, `0x78630020`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C886C` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C8868: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7F03C378`, `0x7FE4FB78`, `0x3960015F`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C88A8` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C88A4: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7FE4FB78`, `0x78630020`, `0x3960015F`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C8E10` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C8E0C: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7FE4FB78`, `0x541B2036`, `0x3960015F`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C8E5C` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C8E54: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3863FFFF`, `0x3960015F`, `0x78630020`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C8EA8` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C8EA4: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7FA3EB78`, `0x7FE4FB78`, `0x3960015F`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C8EE8` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C8EE0: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3863FFFF`, `0x3960015F`, `0x78630020`
- Enclosing funcmap row: `0x006C8070..0x006C9930` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C8070 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C9A28` (bl) in `0x006C9938..0x006C9D38`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x006C3BCC` (bl) in function starting `0x006C3B60`

#### sc at `0x006C9B30` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C9B28: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7FC3F378`, `0x3960015F`, `0x7FA4EB78`
- Enclosing funcmap row: `0x006C9938..0x006C9D38` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C9938 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C3BCC` (bl) in `0x006C3B60..0x006C3C1C`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 0

#### sc at `0x006C9B78` -> r11 = 351 (0x15F) [number only]

- r11 setter instruction(s) found (address: raw word): `0x006C9B74: 0x3960015F`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7FA4EB78`, `0x78630020`, `0x3960015F`
- Enclosing funcmap row: `0x006C9938..0x006C9D38` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6C9938 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x006C3BCC` (bl) in `0x006C3B60..0x006C3C1C`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 0

#### sc at `0x00704328` -> r11 = 348 (0x15C) [sys_memory_allocate (task-stated)]

- r11 setter instruction(s) found (address: raw word): `0x00704308: 0x3960015C`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7C8407B4`, `0x788405A4`, `0x38840400`
- Enclosing funcmap row: `0x007035D8..0x00704E58` name=`` state=`yellow` why='matched, not identified yet' hint="mem_allocate_7035D8 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **6**
  - `0x00704E64` (b, tail) in `0x00704E58..0x00704E68` j_func_007035D8 [green]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 24
      - `0x005E066C` (bl) in function starting `0x005E0658`
      - `0x006B6568` (bl) in function starting `0x006B6550`
      - `0x006D5208` (bl) in function starting `0x006D51A0`
      - `0x006F29F0` (bl) in function starting `0x006F29B8`
      - `0x006F6C2C` (bl) in function starting `0x006F6B08`
      - `0x006F6D80` (bl) in function starting `0x006F6B08`
  - `0x00704EF4` (b, tail) in `0x00704E68..0x00705228`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 4
      - `0x00705228` (b) in function starting `0x00705228`
      - `0x00705240` (b) in function starting `0x00705230`
      - `0x007055D4` (bl) in function starting `0x00705560`
      - `0x00705680` (b) in function starting `0x00705560`
  - `0x00704FDC` (bl) in `0x00704E68..0x00705228`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 4
      - `0x00705228` (b) in function starting `0x00705228`
      - `0x00705240` (b) in function starting `0x00705230`
      - `0x007055D4` (bl) in function starting `0x00705560`
      - `0x00705680` (b) in function starting `0x00705560`
  - `0x007053BC` (bl) in `0x00705248..0x00705560`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 2
      - `0x00705660` (b) in function starting `0x00705560`
      - `0x007056C8` (b) in function starting `0x007056A8`
  - `0x007056D4` (b, tail) in `0x007056A8..0x007056D8` leaf2p_007056A8_627738b6 [green]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x007056E8` (b) in function starting `0x007056D8`
  - `0x00705744` (bl) in `0x007056F0..0x007057BC`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x007057D0` (b) in function starting `0x007057C0`

#### sc at `0x007059D4` -> r11 = 352 (0x160) [sys_memory_get_user_memory_size (task-stated; matches RPCS3 log)]

- r11 setter instruction(s) found (address: raw word): `0x007059C8: 0x39600160`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x39600160`, `0x812A0000`, `0x913F0018`
- Enclosing funcmap row: `0x00705978..0x00705B14` name=`gh_caller_of_1_green_00705978` state=`green` why='GHIDRA SIDE GREEN 2026-12-13 (ghidra_headless_strict)' hint="mem_get_705978 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **0**

**Weak candidates - sc sites NOT proven by the strict scan (r11 literal found only by reading back across a branch or blr; the branch target / flow was not verified by the script):** 0


Unresolved sc sites (no r11 literal found at all): 73 of 604. Counts of 348/352 sites above are therefore lower bounds.

### BLUS30471 - Dynasty Warriors: Strikeforce (ELF + funcmap)

- ELF: `%SAUD_CODEX_DIR%\2026-10-28\task\strikeforce_elf_probe\EBOOT.elf`
- Funcmap: `%SAUD_WORK_DIR%\saud_ps3_forge\SAUD_Sword_Unified_20261211\hub_cache\BLUS30471\funcmap_result.json` (SAUD Function Identity Map v2.2, total=18096 green=9645 yellow=8451 red=0, 23659 rows)
- ELF entry: `0x008034D0`; executable PT_LOAD segments (vaddr, filesz): 0x10000 / 8228320
- Instruction words scanned: 2057080. Total `sc` (0x44000002) instructions: **436**; with r11 resolved by the 12-instruction look-back: 408; unresolved: 28.

Syscall-number histogram (resolved only): 43 x10, 44 x12, 48 x4, 82 x7, 83 x3, 85 x4, 87 x19, 90 x2, 91 x2, 92 x2, 100 x5, 101 x11, 102 x23, 104 x27, 105 x5, 106 x8, 107 x6, 108 x8, 109 x5, 118 x4, 120 x1, 121 x1, 122 x1, 125 x6, 127 x6, 128 x2, 129 x6, 130 x9, 131 x1, 133 x4, 134 x2, 135 x4, 136 x2, 137 x3, 138 x4, 141 x126, 144 x2, 145 x2, 147 x1, 169 x1, 171 x1, 177 x1, 181 x6, 182 x13, 190 x5, 192 x1, 324 x1, 325 x1, 348 x5, 349 x5, 352 x2, 403 x15, 803 x1

Counts of sc sites by r11 number in 341..356 (all resolved sites): 348 x5, 349 x5, 352 x2

**sys_memory range 348..356 sc sites found: 12**

#### sc at `0x0006BB68` -> r11 = 348 (0x15C) [sys_memory_allocate (task-stated)]

- r11 setter instruction(s) found (address: raw word): `0x0006BB40: 0x3960015C`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x7C8407B4`, `0x788405A4`, `0x38840400`
- Enclosing funcmap row: `0x0006BA0C..0x0006C890` name=`` state=`yellow` why='matched, not identified yet' hint="mem_allocate_6BA0C (guessed: area 'mem' from system calls; shape 'dispatch' from the lifted body)"
- Direct callers (bl/b to wrapper start): **4**
  - `0x0006BEE8` (b, tail) in `0x0006BD98..0x0006C890`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 3
      - `0x0006C258` (b) in function starting `0x0006C130`
      - `0x0006C564` (b) in function starting `0x0006C130`
      - `0x0006C86C` (b) in function starting `0x0006C130`
  - `0x0006BF14` (b, tail) in `0x0006BD98..0x0006C890`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 3
      - `0x0006C258` (b) in function starting `0x0006C130`
      - `0x0006C564` (b) in function starting `0x0006C130`
      - `0x0006C86C` (b) in function starting `0x0006C130`
  - `0x0006C4F4` (b, tail) in `0x0006C130..0x0006C890`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x005F53C0` (b) in function starting `0x005CE854`
  - `0x0006C77C` (b, tail) in `0x0006C130..0x0006C890`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x005F53C0` (b) in function starting `0x005CE854`

#### sc at `0x0006CBB8` -> r11 = 352 (0x160) [sys_memory_get_user_memory_size (task-stated; matches RPCS3 log)]

- r11 setter instruction(s) found (address: raw word): `0x0006CBAC: 0x39600160`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x39600160`, `0x812A0004`, `0x912A0000`
- Enclosing funcmap row: `0x0006CB50..0x0006CC90` name=`` state=`yellow` why='matched, not identified yet' hint="mem_get_6CB50 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x0006CD60` (bl) in `0x0006CD50..0x0006CD78` call_func_0006CB50 [green]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00079CF0` (b) in function starting `0x00079CE4`

#### sc at `0x004CA588` -> r11 = 348 (0x15C) [sys_memory_allocate (task-stated)]

- r11 setter instruction(s) found (address: raw word): `0x004CA584: 0x3960015C`; literal immediates proven at the sc site itself: r3(size/ptr)=0x300000 r4(flags)=0x400 r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x78A50020`, `0x38800400`, `0x3960015C`
- Enclosing funcmap row: `0x004CA508..0x004CA640` name=`` state=`yellow` why='matched, not identified yet' hint="mem_allocate_get_4CA508 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x004CA674` (bl) in `0x004CA640..0x004CA998`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084BDC` (bl) in function starting `0x00084BBC`

#### sc at `0x004CA5A0` -> r11 = 348 (0x15C) [sys_memory_allocate (task-stated)]

- r11 setter instruction(s) found (address: raw word): `0x004CA59C: 0x3960015C`; literal immediates proven at the sc site itself: r3(size/ptr)=0x100000 r4(flags)=0x400 r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x78A50020`, `0x38800400`, `0x3960015C`
- Enclosing funcmap row: `0x004CA508..0x004CA640` name=`` state=`yellow` why='matched, not identified yet' hint="mem_allocate_get_4CA508 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x004CA674` (bl) in `0x004CA640..0x004CA998`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084BDC` (bl) in function starting `0x00084BBC`

#### sc at `0x004CA5B8` -> r11 = 348 (0x15C) [sys_memory_allocate (task-stated)]

- r11 setter instruction(s) found (address: raw word): `0x004CA5B4: 0x3960015C`; literal immediates proven at the sc site itself: r3(size/ptr)=0x1700000 r4(flags)=0x400 r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x78A50020`, `0x38800400`, `0x3960015C`
- Enclosing funcmap row: `0x004CA508..0x004CA640` name=`` state=`yellow` why='matched, not identified yet' hint="mem_allocate_get_4CA508 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x004CA674` (bl) in `0x004CA640..0x004CA998`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084BDC` (bl) in function starting `0x00084BBC`

#### sc at `0x004CA5C4` -> r11 = 352 (0x160) [sys_memory_get_user_memory_size (task-stated; matches RPCS3 log)]

- r11 setter instruction(s) found (address: raw word): `0x004CA5BC: 0x39600160`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x44000002`, `0x39600160`, `0x38610070`
- Enclosing funcmap row: `0x004CA508..0x004CA640` name=`` state=`yellow` why='matched, not identified yet' hint="mem_allocate_get_4CA508 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x004CA674` (bl) in `0x004CA640..0x004CA998`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084BDC` (bl) in function starting `0x00084BBC`

#### sc at `0x004CA5EC` -> r11 = 348 (0x15C) [sys_memory_allocate (task-stated)]

- r11 setter instruction(s) found (address: raw word): `0x004CA5E0: 0x3960015C`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=0x400 r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3960015C`, `0x907D0014`, `0x54630016`
- Enclosing funcmap row: `0x004CA508..0x004CA640` name=`` state=`yellow` why='matched, not identified yet' hint="mem_allocate_get_4CA508 (guessed: area 'mem' from system calls)"
- Direct callers (bl/b to wrapper start): **1**
  - `0x004CA674` (bl) in `0x004CA640..0x004CA998`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084BDC` (bl) in function starting `0x00084BBC`

#### sc at `0x004CB444` -> r11 = 349 (0x15D) [number only]

- r11 setter instruction(s) found (address: raw word): `0x004CB440: 0x3960015D`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x419E0080`, `0x807E0010`, `0x3960015D`
- Enclosing funcmap row: `0x004CB318..0x004CB538` name=`` state=`yellow` why='matched, not identified yet' hint="mem_free_4CB318 (guessed: area 'mem' from system calls; shape 'dispatch' from the lifted body)"
- Direct callers (bl/b to wrapper start): **2**
  - `0x004CB608` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`
  - `0x004CB648` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`

#### sc at `0x004CB458` -> r11 = 349 (0x15D) [number only]

- r11 setter instruction(s) found (address: raw word): `0x004CB450: 0x3960015D`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x807E000C`, `0x3960015D`, `0x93BE0010`
- Enclosing funcmap row: `0x004CB318..0x004CB538` name=`` state=`yellow` why='matched, not identified yet' hint="mem_free_4CB318 (guessed: area 'mem' from system calls; shape 'dispatch' from the lifted body)"
- Direct callers (bl/b to wrapper start): **2**
  - `0x004CB608` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`
  - `0x004CB648` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`

#### sc at `0x004CB468` -> r11 = 349 (0x15D) [number only]

- r11 setter instruction(s) found (address: raw word): `0x004CB45C: 0x3960015D`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3960015D`, `0x807E0008`, `0x93BE000C`
- Enclosing funcmap row: `0x004CB318..0x004CB538` name=`` state=`yellow` why='matched, not identified yet' hint="mem_free_4CB318 (guessed: area 'mem' from system calls; shape 'dispatch' from the lifted body)"
- Direct callers (bl/b to wrapper start): **2**
  - `0x004CB608` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`
  - `0x004CB648` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`

#### sc at `0x004CB478` -> r11 = 349 (0x15D) [number only]

- r11 setter instruction(s) found (address: raw word): `0x004CB46C: 0x3960015D`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3960015D`, `0x807E0004`, `0x93BE0008`
- Enclosing funcmap row: `0x004CB318..0x004CB538` name=`` state=`yellow` why='matched, not identified yet' hint="mem_free_4CB318 (guessed: area 'mem' from system calls; shape 'dispatch' from the lifted body)"
- Direct callers (bl/b to wrapper start): **2**
  - `0x004CB608` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`
  - `0x004CB648` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`

#### sc at `0x004CB488` -> r11 = 349 (0x15D) [number only]

- r11 setter instruction(s) found (address: raw word): `0x004CB47C: 0x3960015D`; literal immediates proven at the sc site itself: r3(size/ptr)=not a provable literal r4(flags)=not a provable literal r5=not a provable literal
- Words immediately before the sc (raw, big-endian): `0x3960015D`, `0x807E0000`, `0x93BE0004`
- Enclosing funcmap row: `0x004CB318..0x004CB538` name=`` state=`yellow` why='matched, not identified yet' hint="mem_free_4CB318 (guessed: area 'mem' from system calls; shape 'dispatch' from the lifted body)"
- Direct callers (bl/b to wrapper start): **2**
  - `0x004CB608` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`
  - `0x004CB648` (bl) in `0x004CB538..0x004CB708`  [yellow]; literal-immediate guess before call: r3=? r4=? r5=?; callers of that function: 1
      - `0x00084B2C` (bl) in function starting `0x00084AEC`

**Weak candidates - sc sites NOT proven by the strict scan (r11 literal found only by reading back across a branch or blr; the branch target / flow was not verified by the script):** 1

- `0x004CA570` candidate r11=348 (0x15C); candidate r3/r4/r5 literals (weak) = ?/?/?; in funcmap row 0x004CA508..0x004CA640  [yellow]; words before sc: 0x7C0803A6, 0x382100A0, 0x4E800020

Unresolved sc sites (no r11 literal found at all): 27 of 436. Counts of 348/352 sites above are therefore lower bounds.

## Part 1a - raw instruction words of the only BLUS30471 function containing both sc 348 and sc 352 (funcmap row 0x004CA508..0x004CA640)

Raw big-endian words, no mnemonic decoding applied (so nothing is mis-decoded); 0x44000002 = sc, 0x3960xxxx = li r11,imm, 0x3880xxxx = li r4,imm, 0x3860xxxx = li r3,imm, 0x3C60xxxx = lis r3,imm.

```
0x004CA508: F821FF61
0x004CA50C: 7C0802A6
0x004CA510: FBC10090
0x004CA514: 787E0020
0x004CA518: FBA10088
0x004CA51C: 7C7D1B78
0x004CA520: 7FC3F378
0x004CA524: F80100B0
0x004CA528: FBE10098
0x004CA52C: 4BFFF2AD
0x004CA530: 7C600774
0x004CA534: 38800400
0x004CA538: 2F800000
0x004CA53C: 7FC5F378
0x004CA540: 3960015C
0x004CA544: 3C600360
0x004CA548: 409E0028
0x004CA54C: E80100B0
0x004CA550: 38600000
0x004CA554: EBA10088
0x004CA558: 7C6307B4
0x004CA55C: EBC10090
0x004CA560: EBE10098
0x004CA564: 7C0803A6
0x004CA568: 382100A0
0x004CA56C: 4E800020
0x004CA570: 44000002   <-- sc
0x004CA574: 38BD0004
0x004CA578: 3C600030
0x004CA57C: 78A50020
0x004CA580: 38800400
0x004CA584: 3960015C
0x004CA588: 44000002   <-- sc
0x004CA58C: 38BD0008
0x004CA590: 3C600010
0x004CA594: 78A50020
0x004CA598: 38800400
0x004CA59C: 3960015C
0x004CA5A0: 44000002   <-- sc
0x004CA5A4: 38BD000C
0x004CA5A8: 3C600170
0x004CA5AC: 78A50020
0x004CA5B0: 38800400
0x004CA5B4: 3960015C
0x004CA5B8: 44000002   <-- sc
0x004CA5BC: 39600160
0x004CA5C0: 38610070
0x004CA5C4: 44000002   <-- sc
0x004CA5C8: 80610074
0x004CA5CC: 38BD0010
0x004CA5D0: 38800400
0x004CA5D4: 3C63FFA0
0x004CA5D8: 78A50020
0x004CA5DC: 54630016
0x004CA5E0: 3960015C
0x004CA5E4: 907D0014
0x004CA5E8: 54630016
0x004CA5EC: 44000002   <-- sc
0x004CA5F0: 7FC3F378
0x004CA5F4: 4BFFF861
0x004CA5F8: 7C600774
0x004CA5FC: 7FC3F378
0x004CA600: 2F800000
0x004CA604: 419EFF48
0x004CA608: 4BFFFC59
0x004CA60C: E80100B0
0x004CA610: 78630620
0x004CA614: EBA10088
0x004CA618: EBC10090
0x004CA61C: 7C0803A6
0x004CA620: 3863FFFF
0x004CA624: EBE10098
0x004CA628: 382100A0
0x004CA62C: 78630FE0
0x004CA630: 7C630034
0x004CA634: 5463D97E
0x004CA638: 7C6307B4
0x004CA63C: 4E800020
```

Manual decode of the raw words above (every word can be re-checked from the listing; PowerPC big-endian encodings):
- `0x004CA540: 3960015C` = li r11,0x15C (348). `0x004CA544: 3C600360` = lis r3,0x360 (r3=0x3600000, 54 MiB). `0x004CA534: 38800400` = li r4,0x400. `0x004CA53C: 7FC5F378` = mr r5,r30. `0x004CA548: 409E0028` = bne to 0x004CA570, which is the first sc in the function (`0x004CA570`, a 4th sys_memory_allocate site; the strict scan cannot see it because of the branch/blr in between, so it appears only as a weak candidate).
- Then three more sys_memory_allocate sites with literal sizes and flags=0x400: `0x004CA588` size 0x300000 (3 MiB), `0x004CA5A0` size 0x100000 (1 MiB), `0x004CA5B8` size 0x1700000 (23 MiB); r5 = r29+4, r29+8, r29+0xC (out-pointers).
- `0x004CA5BC: 39600160` = li r11,0x160 (352); `0x004CA5C0: 38610070` = addi r3,r1,0x70 (out buffer on stack); sc at `0x004CA5C4` = sys_memory_get_user_memory_size.
- `0x004CA5C8: 80610074` = lwz r3,0x74(r1) (second word of the 8-byte out buffer); `0x004CA5D4: 3C63FFA0` = addis r3,r3,-0x60 (subtract 0x600000 = 6 MiB); `0x004CA5DC/0x004CA5E8: 54630016` = rlwinm r3,r3,0,0,11 (round down to a 1 MiB multiple); `0x004CA5E4: 907D0014` = stw r3,0x14(r29); `0x004CA5D0: 38800400` = li r4,0x400; `0x004CA5D8: 78A50020` preceded by `0x004CA5CC: 38BD0010` = addi r5,r29,0x10; sc 348 at `0x004CA5EC`.
- Reading (from the words, not from a run): this function allocates its size for the LAST sys_memory_allocate from the value returned by sys_memory_get_user_memory_size (second word at sp+0x74, which RPCS3 prints as Avail), minus 6 MiB, rounded down to 1 MiB. So an inconsistency between what ps3recomp reports as available memory and what its sys_memory_allocate accepts (or an earlier allocation shrinking the pool) would produce exactly an ENOMEM on that sc 348. This is a static HYPOTHESIS about the call site; whether it is the 126 MB failure of issue 876 is NOT proven here. For reference only: with the pool Hammer cites (213 MiB) and ONLY the four literal allocations of 54 + 3 + 1 + 23 = 81 MiB made first, the computed size would be 213 - 81 - 6 = 126 MiB (arithmetic on the cited number; it matches the 126 MB in the issue but depends on no other earlier allocation and on Hammer figure being the available size, neither of which is verified).

## Part 1b - cross-check of RPCS3 log PCs against the Ratchet ELF bytes

- log line 23723: PC `0x007059D4` (sys_memory_get_user_memory_size): word@PC=0x44000002, word@PC-4=0x913F0018, word@PC+4=0x83A2A2A0; funcmap row: 0x00705978..0x00705B14 gh_caller_of_1_green_00705978
- log line 23970: PC `0x0049362C` (sys_memory_get_user_memory_size): word@PC=0x44000002, word@PC-4=0x7F23CB78, word@PC+4=0x80610074; funcmap row: 0x004935D8..0x0049378C 
- log line 24353: PC `0x0049372C` (sys_memory_get_user_memory_size): word@PC=0x44000002, word@PC-4=0x939D000C, word@PC+4=0x83E10074; funcmap row: 0x004935D8..0x0049378C 
- log line 24464: PC `0x0036DD74` (sys_memory_container_create): word@PC=0x44000002, word@PC-4=0x39600155, word@PC+4=0x2E1B0000; funcmap row: 0x0036DCD8..0x0036DEA0 gh_caller_of_5_green_0036DCD8
- log line 24467: PC `0x0036DDA8` (sys_memory_container_destroy): word@PC=0x44000002, word@PC-4=0x39600156, word@PC+4=0x3BE00000; funcmap row: 0x0036DCD8..0x0036DEA0 gh_caller_of_5_green_0036DCD8
- log line 24491: PC `0x00704328` (sys_memory_allocate): word@PC=0x44000002, word@PC-4=0x38840400, word@PC+4=0x2E030000; funcmap row: 0x007035D8..0x00704E58 
- log line 25060: PC `0x0048EE10` (sys_memory_container_create): word@PC=0x44000002, word@PC-4=0x39600155, word@PC+4=0x813D0000; funcmap row: 0x0048ED38..0x0048EE8C gh_caller_of_2_green_0048ED38

(0x44000002 = sc. If word@PC is not sc but word@PC+4 or PC-4 is, RPCS3 logs the neighbouring address.)

## Part 2 - OBSERVED in the RPCS3 log (Ratchet BCES00301 only)

Name mapping used in this report: only numbers 348 and 352 are named by the task; 341 and 342 are named here only because the log PCs 0x0036DD74/0x0048EE10 and 0x0036DDA8 have li r11,0x155 (341) / li r11,0x156 (342) and the log calls them sys_memory_container_create / sys_memory_container_destroy. 349, 350, 351, 353 are listed by number only.

Source: `%SAUD_WORK_DIR%\saud_ps3_forge\side_split_20261213\salem_out\RPCS3_water_fix_test_full.log` ; all lines containing "sys_memory" (line number: text). Times are RPCS3 uptime since process start.

```
22802: .W 0:00:06.583746 {PPU[0x1000000] Thread (main_thread) [liblv2: 0x00ff3ddc]} sys_memory: sys_memory_allocate(size=0x10000, flags=0x200, alloc_addr=*0xd0010cb4)
22803: .! 0:00:06.583837 {PPU[0x1000000] Thread (main_thread) [liblv2: 0x00ff3ddc]} sys_memory: sys_memory_allocate(): Allocated 0x10000000 address (size=0x10000)
22804: .W 0:00:06.583915 {PPU[0x1000000] Thread (main_thread) [liblv2: 0x00ff7788]} sys_memory: sys_memory_allocate(size=0x80000, flags=0x200, alloc_addr=*0xd0010c10)
22805: .! 0:00:06.583989 {PPU[0x1000000] Thread (main_thread) [liblv2: 0x00ff7788]} sys_memory: sys_memory_allocate(): Allocated 0x10010000 address (size=0x80000)
23723: .W 0:00:06.645208 {PPU[0x1000000] Thread (main_thread) [0x007059d4]} sys_memory: sys_memory_get_user_memory_size(mem_info=*0xd0010ba4): Avail=0xc2a0000, Total=0xd300000
23970: .W 0:00:06.665634 {PPU[0x1000000] Thread (main_thread) [0x0049362c]} sys_memory: sys_memory_get_user_memory_size(mem_info=*0xd00107d0): Avail=0xc298000, Total=0xd300000
24353: .W 0:00:06.748599 {PPU[0x1000000] Thread (main_thread) [0x0049372c]} sys_memory: sys_memory_get_user_memory_size(mem_info=*0xd00107d0): Avail=0x498000, Total=0xd300000
24464: .W 0:00:06.945156 {PPU[0x100000b] Thread (CheckThread()) [0x0036dd74]} sys_memory: sys_memory_container_create(cid=*0xd0080ee0, size=0x300000)
24467: .W 0:00:06.950898 {PPU[0x100000b] Thread (CheckThread()) [0x0036dda8]} sys_memory: sys_memory_container_destroy(cid=0x3f000000)
24491: .W 0:00:06.953397 {PPU[0x1000000] Thread (main_thread) [0x00704328]} sys_memory: sys_memory_allocate(size=0x100000, flags=0x400, alloc_addr=*0xd0010420)
24492: .! 0:00:06.953462 {PPU[0x1000000] Thread (main_thread) [0x00704328]} sys_memory: sys_memory_allocate(): Allocated 0x50000000 address (size=0x100000)
25060: .W 0:00:06.961486 {PPU[0x1000000] Thread (main_thread) [0x0048ee10]} sys_memory: sys_memory_container_create(cid=*0xa093e4, size=0x500000)
25183:     * sys_memory_get_user_memory_size [4]
25188:     * sys_memory_allocate [3]
25196:     * sys_memory_container_create [2]
25205:     * sys_memory_container_destroy [1]
26214:     * sys_memory_get_user_memory_size [4]
26222:     * sys_memory_allocate [3]
26231:     * sys_memory_container_create [2]
26240:     * sys_memory_container_destroy [1]
```

Totals: 20 matching lines. Lines marked with a star are RPCS3 end-of-run statistics entries, not call events. Note Total=0xd300000 is 211 MiB as seen in this RPCS3 run.

## Part 3 - STILL MISSING for HammerD72 on sp00nznet/ps3recomp#876

- No ps3recomp runtime log of Dynasty Warriors: Strikeforce (BLUS30471) exists among the materials analysed here (the five files fingerprinted above); the only run log is an RPCS3 (emulator) log of Ratchet, which does not contain the 126 MB ENOMEM failure.
- Needed: a ps3recomp run log of BLUS30471 showing every sys_memory_allocate / sys_memory_get_user_memory_size call in order with size, flags and returned avail/total values, up to the 126 MB allocation that returns ENOMEM.

Why static analysis cannot replace it: static ELF analysis only shows where sc 348 / sc 352 appear and which functions call them, but not how often each call site runs, in what order, or with what runtime size arguments (the size argument is not a provable literal at the sites listed above unless shown). The ENOMEM depends on the running pool state (per HammerD72, an earlier allocation may be using up the 213 MiB pool, containers, and HLE behaviour), which exists only in a real execution trace from the recompiled build.

