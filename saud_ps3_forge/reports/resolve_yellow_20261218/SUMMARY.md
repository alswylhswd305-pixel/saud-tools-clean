# resolve-yellow verification summary (2026-12-18)

Read-only runs on copies; inputs named by file name only. guarded, not_code and interior_label are separate buckets, never counted as green.

## BCES00301 pass10r

| Status | Before | After |
|---|---:|---:|
| green | 26626 | 26953 |
| guarded | 0 | 0 |
| interior_label | 0 | 0 |
| not_code | 5012 | 5012 |
| red | 0 | 0 |
| yellow | 338 | 11 |

Rows examined: 338. originals_unchanged: true. green_without_proof: 0.

Diagnosis: interior_label 327, other 1, unknown_callers 10

| Diagnosis | Transitions |
|---|---|
| interior_label | yellow->green: 327 |
| other | yellow->yellow: 1 |
| unknown_callers | yellow->yellow: 10 |

Proof rules of changed rows: RY-INT1 interior label reached only from inside its parent: 327

## BCES00301 Proofline v122 (side push3)

| Status | Before | After |
|---|---:|---:|
| green | 24303 | 24303 |
| guarded | 0 | 2 |
| interior_label | 1546 | 1546 |
| not_code | 0 | 6 |
| red | 1 | 1 |
| yellow | 777 | 769 |

Rows examined: 778. originals_unchanged: true. green_without_proof: 0.

Diagnosis: eh_only 7, other 466, unbounded_jump_table 2, unknown_callers 296, untranslated_words 7

| Diagnosis | Transitions |
|---|---|
| eh_only | yellow->yellow: 7 |
| other | yellow->yellow: 466 |
| unbounded_jump_table | yellow->guarded: 2 |
| unknown_callers | yellow->yellow: 296 |
| untranslated_words | red->red: 1, yellow->not_code: 6 |

Proof rules of changed rows: RY-PAD1 pure alignment padding, unreferenced: 6

Standing hold rows (status never changed): 0x0062BE94, 0x007147E0

Guarded rows: 0x000293C0, 0x005B1754

## NPUA80480 p6 side map

| Status | Before | After |
|---|---:|---:|
| green | 15680 | 16031 |
| guarded | 0 | 6 |
| interior_label | 0 | 932 |
| not_code | 6059 | 8868 |
| red | 2 | 1 |
| yellow | 12872 | 8775 |

Rows examined: 12874. originals_unchanged: true. green_without_proof: 0.

Diagnosis: eh_only 49, interior_label 2822, other 1922, unbounded_jump_table 6, unknown_callers 5255, untranslated_words 2820

| Diagnosis | Transitions |
|---|---|
| eh_only | yellow->yellow: 49 |
| interior_label | red->interior_label: 1, yellow->green: 351, yellow->interior_label: 931, yellow->yellow: 1539 |
| other | yellow->yellow: 1922 |
| unbounded_jump_table | yellow->guarded: 6 |
| unknown_callers | yellow->yellow: 5255 |
| untranslated_words | red->red: 1, yellow->not_code: 2809, yellow->yellow: 10 |

Proof rules of changed rows: RY-INT1 interior label reached only from inside its parent: 1283, RY-PAD1 pure alignment padding, unreferenced: 2809

Guarded rows: 0x00427EC8, 0x00432330, 0x00437128, 0x00440610, 0x00452890, 0x0045F30C

