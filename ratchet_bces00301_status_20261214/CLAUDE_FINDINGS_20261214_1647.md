# Findings and proposals of 2026-12-14 16:47 (Kuwait time, UTC+3)

> **Status (updated after 16:57):** sections 2 to 5 are **PROPOSED, NOT APPLIED, NOT TESTED**.
> Section 1 (water): **fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3.**
> Nothing described here has been applied to rc1 itself. This is a summary written in our own words; the working conversation itself is not published.

All live measurements below were taken while rc1 was in its **menu** state (about 81 FPS, 44-46 draws), not in a stage. rc1 itself, its sandbox, the game files and the sources were not changed.

## 1. Water on the ship deck

* **Which draw paints it:** the bright pattern over the deck is the **sea surface**, draw (event) 23662 in the frame capture (vertex shader 18600, pixel shader 18601, 45 indices). Swapping only that draw's pixel shader for solid magenta in the replay coloured 267,990 of 675,840 pixels (39.7%) magenta, which is the whole deck.
* **The cause:**
  * The sea is blended with the RSX factors CONSTANT_COLOR / ONE_MINUS_CONSTANT_COLOR (0x8001 / 0x8002).
  * The D3D12 backend maps them to D3D12's blend factor, but never calls `OMSetBlendFactor`.
  * The command layer has no handler for RSX method 0x031C (BLEND_COLOR), so the game's blend colour is dropped.
  * D3D12 therefore uses the default factor 1, and the sea is written at full strength over the floor.
  * The floor itself is drawn correctly before the sea (floor depth 0.965312, sea 0.964774, the LESS_EQUAL test passes).
  * In that frame 11 of 1866 draws use the blend factor, all with the same sea shader pair.
* **Correction:** the analysis of 2026-12-08 was wrong. Draw 10049 is the **floor tiles**, not the water. The earlier `FP_SKIP_DECK` test skipped the floor, which is why it did not fix the water.
* **Proposed fix (side build only, no draw hidden or skipped):**
  1. Handle method 0x031C and store the blend colour.
  2. Call `OMSetBlendFactor` with that colour when a draw uses a constant blend factor.
  3. Add `SAUD_BLENDCOLOR_OFF=1` to switch back to today's behaviour in the same binary (A-B-A test).
  4. First log the real 0x031C values: the game's blend colour has not been read yet, so the original look (a faint wet sheen or no visible sea) is not known.
* **Side build (after 16:47):** the patch script `proposed_20261214/apply_bc_patch.py` was applied to side copies of the two runtime sources, and two side executables (fix on, fix off) were linked at 16:53. rc1 itself was not changed.
* **Status: fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3.**
  * The side build logs show the fix switched on (`[saud-blendcolor] ON`) and the blend colour written by method 0x031C.
  * A side-by-side comparison of the side build with the fix on and off (runs between 16:56 and 17:01) shows a clear picture change on the deck from about 92 s on. That comparison has no RPCS3 reference frame, so it does not show that the result matches the original game.
  * The slight remaining glow/bloom-like effect is still open.
* The fix as a diff: `proposed_20261214/commands_bc.diff` (commands layer: store 0x031C and 0x037C) and `proposed_20261214/backend_bc.diff` (backend: record the constant per draw and call `OMSetBlendFactor`).

## 2. Audio

* rc1's audio session is active and not muted, but the output is **effectively silence**: a 6 s loopback recording measured RMS -44.6 dBFS, almost all of it a DC offset.
* The near-silence is **already in the samples the game writes into its own cellAudio port** (8 channels): the centre channel holds a constant offset of about -0.0124, the front left is very quiet, the rest about 0. The mixer's downmix (centre x 0.5) explains the measured DC exactly.
* So the cause is upstream, in the game's own sound path. It is **not found yet**. All measurements were in the menu; a gameplay sample is still needed.
* Proposed next steps: record the same menu in RPCS3 as a level reference, and log in a side copy which SPU job writes the port, which sound files open, and whether voice start and volume calls run.

## 3. Movies

* 45 movie files, all **Bink 1**, 238.5 MB. **Only `s11_works_rt` is a real cut-scene** (747x431, 30 fps, 90.03 s, stereo audio). The other 44 are short (2-4 s), silent menu, preview or banner clips.
* rc1 decodes movies with the game's own recompiled Bink code, so it can only play Bink 1 files, and FFmpeg has no Bink encoder.
* **Proposed:** upscale offline and show the result through a **host-side 4K overlay** in a side build, while the game's own Bink decode keeps running for timing and audio. Nothing has been converted.
* Open questions for the owner:
  1. The installed ffmpeg is a GPL build; under the no-GPL rule it should not be used. Alternatives are Windows Media Foundation or an LGPL-only ffmpeg build (a new download, needs approval).
  2. Does the Real-ESRGAN approval of 2026-11-30 (given for the Strikeforce remaster) also cover Ratchet?

## 4. Performance

* **Two** threads are at about 99% of a core, not one: `ppu main` and `AnarkMovieManagerThread`.
* In the menu, 82% (main) and 97.4% (Anark) of the samples are inside `sys_timer_usleep`, a waiting loop (short sleeps done as a busy wait), not game work. The busiest guest functions on the main thread are small (func_00564210 2.0%, func_00564E58 1.0%, func_00663EEC 0.6%).
* So a thread at 100% does not prove the CPU limits the FPS. **An in-stage sample is still needed** before any change.
* Proposed A/B in a side copy with existing switches, no code change: `PS3_USLEEP_WAIT_US`, `PS3_POLLTOP`, `PS3_WAIT_OBJ`.
* Process note: the instruction-pointer samples briefly paused threads of a running rc1 that the analyst had not started, against the rule not to suspend processes one did not start. It was stopped when the safety check refused, and the game kept running.

## 5. SPU

* Correction to the earlier summary "SPU code is still interpreted": most SPU code in rc1 already runs as lifted native code (30,754 symbols from `spu_recomp`, plus the job modules). Only the **self-modifying-code sites** go to the interpreter: 64 sites (57 in one image, 7 in another), with at least 2^25 hand-offs, at least about 14,000 per second.
* In the menu the SPU manager thread spent 83.4% blocked, 12.8% in lifted code and **0.07% in the interpreter**, so the interpreter is not what holds the frame rate back. Static lifting removes the last interpreter dependency; the expected FPS gain is small. Re-measure in a stage.
* **A plan is written; the first part is not built.** Plan: capture each modified-code variant, lift it offline with the MIT lifter, dispatch by hash, prove each variant in lockstep against the interpreter, and keep the interpreter for unknown hashes. First slice: the 42-site stub group at 0x1AE80-0x1AFD0. All steps need a game run of a side copy.

## 6. Files in this repository for these items

| File | What |
|---|---|
| `proposed_20261214/apply_bc_patch.py` | The patch script for the water fix (section 1). It edits only side copies of two runtime sources, backs them up first, and refuses to write if an anchor is not found exactly once. Applied in a side build (see section 1). Only change for publishing: its folder path became relative to the script, and an SPDX header was added. |
| `proposed_20261214/commands_bc.diff`, `proposed_20261214/backend_bc.diff` | The change the script makes, as unified diffs (15 and 65 added lines). Added in the following update. They contain only the blend-colour host code and a few context lines of the runtime sources, which are modified MIT ps3recomp files already published in `rc1_build/runtime_layer/src/`. No game code. |
| not included | The two side executables, objects and linker maps of the later side build (binaries), the patched full copies of the runtime sources (large copies; the diffs show the change), frame captures, screenshots and the audio recording (game data), and the reports themselves (summarised here). |

## العربية (ملخص قصير)

**البنود 2 إلى 5 مقترحات لم تُطبَّق ولم تُختبر. أما الماء (البند 1): طُبِّق الإصلاح في نسخة جانبية، واختفت مشكلة الماء حسب تجربة سعود في اللعب الساعة 16:57، وبقي توهج خفيف، ولم تتم المقارنة مع RPCS3 بعد.**

* **الماء:** السبب أن سطح البحر يُمزج بعامل لون ثابت، لكن طبقة D3D12 لا تضبط هذا العامل أبدًا، ولا يوجد معالج للأمر 0x031C، فيصبح العامل 1 ويغطي البحر 267,990 من 675,840 بكسل (39.7%). تحليل 2026-12-08 كان خاطئًا: الرسم 10049 هو بلاط الأرضية وليس الماء. طُبِّق الإصلاح في نسخة جانبية، واختفت مشكلة الماء حسب تجربة اللعب الساعة 16:57، مع بقاء توهج خفيف، ولم يُتحقق منه مقابل RPCS3 بعد.
* **الصوت:** rc1 شبه صامت (RMS ‏-44.6 dBFS)، والصمت موجود أصلًا في بيانات منفذ الصوت التي تكتبها اللعبة. السبب الأصلي لم يُعثر عليه بعد.
* **الفيديو:** 45 ملف Bink 1، وواحد فقط منها مشهد حقيقي هو `s11_works_rt`. المقترح طبقة عرض 4K على الجهاز المضيف.
* **الأداء:** خيطان عند 99%، ومعظمهما انتظار داخل `sys_timer_usleep` في القائمة. يلزم قياس داخل المرحلة.
* **SPU:** الخطة مكتوبة ولم يُبنَ الجزء الأول.
* **أسئلة مفتوحة للمالك:** نسخة ffmpeg المثبتة برخصة GPL؛ وهل موافقة Real-ESRGAN بتاريخ 2026-11-30 تشمل Ratchet؟
