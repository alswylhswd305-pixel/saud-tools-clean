# SAUD tool audit (hub_audit.py, 20261208_102601)

Measured: 83 test files, each run 2 times in its own scratch folder with 8 workers; wall 52.5 s, sum of test time 319.9 s (x6.09).
Verdicts: COPY 3, NOT A TEST 1, NOT RUN 1, fail 6, pass 72. Not deterministic: 2.
Source folders changed during the runs: 1 folder(s), 2 entries; tests named by the one-at-a-time re-run: 0 (0.3 s); changed with no test named: 1 folder(s).
A passing self-test proves the tool on its own known case only; it is not Level 4 verification of a game change.

## Test files

| test | verdict | proof | seconds | deterministic | problem |
|---|---|---|---|---|---|
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\test_draw_wire.py` | pass | ALL OK | 0.3/0.3 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\test_meshmath.py` | pass | ALL OK | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\test_rdc_run.py` | pass | ALL OK | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_annotate_shot.ps1` | pass | ALL OK; 4 OK checks | 1.4/1.0 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_contact_sheet.py` | pass | ALL OK; 3 OK checks | 0.3/0.2 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_guest_peek.py` | pass | ALL OK; 3 OK checks | 0.2/0.2 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_lift_one_jobmod.py` | pass | ALL OK; 3 OK checks | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_lift_reloc_pieces.py` | pass | ALL OK; 4 OK checks | 0.4/0.4 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_make_hits_copy.py` | pass | ALL OK; 11 OK checks | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_make_rsx_commands_copy.py` | pass | ALL OK | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_make_spu_channels_copy.py` | pass | ALL OK | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_psarc_find.py` | pass | ALL OK | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_run_summary.py` | pass | ALL OK; 2 OK checks | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_sample_when_running.py` | pass | ALL OK | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_sandbox_sample_run.py` | pass | ALL OK | 0.2/0.2 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_sync_peek.py` | pass | ALL OK; 3 OK checks | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\test_vtx_format_tester.py` | pass | ALL OK | 0.4/0.4 | yes |  |
| `SAUD_Universal_Recomp\patches_20261204\t123rc18\boxpack\test_runtime_t124.py` | COPY (canonical passes) | unittest: 11 tests | 0.2/0.2 | yes | ERROR: test_decode_reads_only_the_hashed_element_bytes (__main__.T124Compiled.test_decode_reads_only_the_hashed_element_bytes); Traceback (most recent call last): |
| `SAUD_Universal_Recomp\patches_20261204\t123rc18\test_runtime_t123_rc18.py` | fail | unittest: 12 tests | 0.2/0.2 | yes | ERROR: test_key_carries_level (__main__.T123Aniso.test_key_carries_level); Traceback (most recent call last): |
| `SAUD_Universal_Recomp\patches_20261204\t127\test_runtime_t127.py` | COPY (canonical passes) | unittest: 0 tests | 0.2/0.1 | yes | ERROR: setUpClass (__main__.T127Shaders); Traceback (most recent call last): |
| `SAUD_Universal_Recomp\patches_20261204\t128\test_runtime_t128.py` | COPY (canonical passes) | unittest: 3 tests | 0.2/0.1 | yes | ERROR: test_mfc_cache_on (__main__.T128Launcher.test_mfc_cache_on); Traceback (most recent call last): |
| `SAUD_Universal_Recomp\tests\test_audio_tool.py` | pass | unittest: 5 tests OK | 0.2/0.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_autoconv.py` | pass | unittest: 24 tests OK | 1.9/1.8 | yes |  |
| `SAUD_Universal_Recomp\tests\test_fast_bot.py` | pass | unittest: 23 tests OK | 0.7/0.7 | yes |  |
| `SAUD_Universal_Recomp\tests\test_fixdb.py` | pass | unittest: 5 tests OK | 0.2/0.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_fixlib.py` | pass | unittest: 6 tests OK | 0.9/0.9 | yes |  |
| `SAUD_Universal_Recomp\tests\test_fps_system.py` | pass | unittest: 26 tests OK | 4.2/4.0 | yes |  |
| `SAUD_Universal_Recomp\tests\test_hangdump.py` | pass | unittest: 7 tests OK | 0.3/0.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_hle_priority.py` | pass | unittest: 4 tests OK | 0.3/0.3 | yes |  |
| `SAUD_Universal_Recomp\tests\test_knowledge.py` | pass | unittest: 11 tests OK | 1.4/1.4 | yes |  |
| `SAUD_Universal_Recomp\tests\test_link_verifier.py` | pass | unittest: 23 tests OK | 0.3/0.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_local_ai.py` | pass | unittest: 15 tests OK | 0.5/0.4 | yes |  |
| `SAUD_Universal_Recomp\tests\test_pipeline.py` | pass | unittest: 4 tests OK | 0.1/0.1 | yes |  |
| `SAUD_Universal_Recomp\tests\test_pkg_support.py` | pass | unittest: 20 tests OK | 0.3/0.4 | yes |  |
| `SAUD_Universal_Recomp\tests\test_red12_fixes.py` | pass | unittest: 12 tests OK | 1.1/1.0 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_dbalias.py` | pass | unittest: 7 tests OK | 1.1/1.1 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_rtalias.py` | fail | unittest: 13 tests | 0.2/0.2 | yes | ERROR: test_hash (__main__.RenderTargetAliasManifestTests.test_hash); Traceback (most recent call last): |
| `SAUD_Universal_Recomp\tests\test_runtime_spuq.py` | fail | unittest: 9 tests | 0.2/0.1 | yes | FAIL: test_objects_match_manifest_hashes (__main__.SpuEventQueueManifestTests.test_objects_match_manifest_hashes); Traceback (most recent call last): |
| `SAUD_Universal_Recomp\tests\test_runtime_spurecomp.py` | pass | unittest: 13 tests OK | 0.2/0.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t114.py` | pass | unittest: 16 tests OK | 0.9/0.9 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t115.py` | pass | unittest: 15 tests OK | 2.3/1.7 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t116.py` | pass | unittest: 24 tests OK | 1.1/0.9 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t120.py` | pass | unittest: 19 tests OK | 1.8/1.8 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t121.py` | pass | unittest: 12 tests OK | 0.9/0.9 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t122.py` | pass | unittest: 11 tests OK | 1.9/1.7 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t122_hdr.py` | pass | unittest: 9 tests OK | 1.4/1.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t123_rc18.py` | pass | unittest: 12 tests OK | 1.7/1.8 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t124.py` | pass | unittest: 11 tests OK | 2.5/2.5 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t125.py` | pass | unittest: 8 tests OK | 10.1/10.1 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t126.py` | pass | unittest: 10 tests OK | 0.8/0.9 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t127.py` | pass | unittest: 15 tests OK | 4.7/5.0 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t128.py` | pass | unittest: 8 tests OK | 1.0/0.6 | yes |  |
| `SAUD_Universal_Recomp\tests\test_runtime_t128_sidebuilds.py` | pass | unittest: 23 tests OK | 1.7/1.7 | yes |  |
| `SAUD_Universal_Recomp\tests\test_saud_profile.py` | pass | unittest: 14 tests OK | 0.2/0.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_spurs_autolift.py` | fail | unittest: 18 tests | 0.5/0.4 | yes | FAIL: test_manifest_links_the_object (__main__.RuntimeLayerSpuThreadSlots.test_manifest_links_the_object); Traceback (most recent call last): |
| `SAUD_Universal_Recomp\tests\test_system_ui.py` | pass | unittest: 12 tests OK | 3.6/4.0 | yes |  |
| `SAUD_Universal_Recomp\tests\test_t129_missing_imports.py` | pass | unittest: 15 tests OK | 0.2/0.2 | yes |  |
| `SAUD_Universal_Recomp\tests\test_t130_movie_skip.py` | pass | unittest: 14 tests OK | 3.6/4.0 | yes |  |
| `SAUD_Universal_Recomp\tests\test_verify_integrate.py` | pass | unittest: 12 tests OK | 0.6/0.7 | yes |  |
| `SAUD_Universal_Recomp\tools\load_trace_doctor\test_load_trace_doctor.py` | pass | unittest: 3 tests OK | 0.4/0.4 | yes |  |
| `SAUD_Universal_Recomp\tools\test_local_commit.py` | pass | ALL OK; 5 OK checks | 1.8/1.6 | yes |  |
| `SAUD_Universal_Recomp\tools\test_make_tools_index.py` | pass | ALL OK; 3 OK checks | 0.2/0.2 | yes |  |
| `sfauto\tools\first_connection_game\test_fcg.py` | fail | unittest: 17 tests | 11.8/6.3 | NO | ERROR: test_api (__main__.TestServer.test_api); Traceback (most recent call last): |
| `sfauto\tools\first_connection_game_partswitch\test_fcg.py` | fail | unittest: 17 tests | 11.8/11.9 | NO | ERROR: test_api (__main__.TestServer.test_api); Traceback (most recent call last): |
| `sfauto\tools\first_connection_game_partswitch\test_partswitch.py` | pass | unittest: 7 tests OK; ALL OK | 3.8/3.9 | yes |  |
| `sfauto\tools\first_connection_game_partswitch\test_waterboundary.py` | pass | ALL OK; 24 OK checks | 11.5/11.7 | yes |  |
| `sfauto\tools\recomp_doctor\bisect_orig\test_bisect.py` | pass | unittest: 4 tests OK | 0.2/0.2 | yes |  |
| `sfauto\tools\recomp_doctor\orig\test_doctor.py` | pass | unittest: 4 tests OK | 0.2/0.1 | yes |  |
| `sfauto\tools\recomp_doctor\test_doctor_extra.py` | pass | unittest: 16 tests OK | 1.7/1.8 | yes |  |
| `sfauto\tools\recomp_doctor\test_sf_doctor.py` | pass | unittest: 14 tests OK | 0.2/0.2 | yes |  |
| `sfauto\tools\saud_hub\test_fcg.py` | pass | unittest: 17 tests OK | 4.2/4.9 | yes |  |
| `sfauto\tools\saud_hub\test_gamescanner.py` | pass | unittest: 10 tests OK | 1.1/1.3 | yes |  |
| `sfauto\tools\saud_hub\test_hub.py` | pass | unittest: 18 tests OK | 5.1/5.2 | yes |  |
| `sfauto\tools\saud_hub\test_hub_audit.py` | pass | unittest: 13 tests OK | 16.1/15.2 | yes | reviewed by hand: the risky lines are TEXT written into invented test files in a temp folder; those files are only screened, never run (Claude 2026-12-08) |
| `sfauto\tools\saud_hub\test_hubtools.py` | NOT RUN |  |  | - | deletes outside a temp folder? (else: os.remove(p)) |
| `sfauto\tools\saud_hub\test_partswitch.py` | pass | unittest: 8 tests OK; ALL OK | 5.5/5.5 | yes |  |
| `sfauto\tools\saud_hub\test_saud_function_intelligence.py` | pass | unittest: 7 tests OK | 14.6/11.3 | yes |  |
| `sfauto\tools\saud_hub\test_waterboundary.py` | pass | ALL OK; 30 OK checks | 11.8/11.7 | yes |  |
| `sfauto\tools\saud_recovery\audio\test_audio_recovery.py` | pass | unittest: 10 tests OK | 0.3/0.3 | yes |  |
| `sfauto\tools\saud_recovery\rsx\test_rsx.py` | pass | unittest: 14 tests OK | 0.4/0.4 | yes |  |
| `sfauto\tools\saud_recovery\test_saud_audio_adapter.py` | pass | unittest: 11 tests OK | 0.3/0.3 | yes |  |
| `sfauto\tools\saud_recovery\test_saud_rsx_adapter.py` | pass | unittest: 8 tests OK | 0.3/0.3 | yes |  |
| `sfauto\tools\test_saud_recorder.py` | NOT A TEST |  | 0.9/0.9 | yes | Traceback (most recent call last): |

## Tools (inventory joined with the test results)

| tool | works | test | problem | fix |
|---|---|---|---|---|
| `SAUD_Universal_Recomp\BCES00301\analyze_order.py` | not run (syntax ok) | none | no self-test on a known case | add test_analyze_order with a small known case |
| `SAUD_Universal_Recomp\BCES00301\BCES00301\build_env.bat` | not run | none | no self-test on a known case | add test_build_env with a small known case |
| `SAUD_Universal_Recomp\BCES00301\BCES00301\build_inf1_env.bat` | not run | none | no self-test on a known case | add test_build_inf1_env with a small known case |
| `SAUD_Universal_Recomp\BCES00301\BCES00301\build_inf2_env.bat` | not run | none | no self-test on a known case | add test_build_inf2_env with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\build_side.bat` | not run | none | no self-test on a known case | add test_build_side with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\side_link.py` | starts (--help only) | none | no self-test on a known case | add test_side_link with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\lift_one_jobmod.py` | yes (own test passed twice) | test_lift_one_jobmod.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\lift_reloc_pieces.py` | yes (own test passed twice) | test_lift_reloc_pieces.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\make_rsx_commands_copy.py` | yes (own test passed twice) | test_make_rsx_commands_copy.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\make_spu_channels_copy.py` | yes (own test passed twice) | test_make_spu_channels_copy.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\extract_game_joliet.py` | not run (syntax ok) | none | no self-test on a known case | add test_extract_game_joliet with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\build_inf2e_env.bat` | not run | none | no self-test on a known case | add test_build_inf2e_env with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\build_wws1_dry.bat` | not run | none | no self-test on a known case | add test_build_wws1_dry with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\order2.py` | not run (syntax ok) | none | no self-test on a known case | add test_order2 with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\wws1\build_rl_objs.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_rl_objs with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\wws1\build_wws1.bat` | not run | none | no self-test on a known case | add test_build_wws1 with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\wws1\build_wws3.bat` | not run | none | no self-test on a known case | add test_build_wws3 with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\wws1\dbg.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_dbg with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\wws1\dbg2.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_dbg2 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\build_env.bat` | not run | none | no self-test on a known case | add test_build_env with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\build_t129\build_t129.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_t129 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\build_t130\build_t130.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_t130 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\build_t130\build_t130_f10.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_t130_f10 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_dbprof.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_dbprof with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_disptex.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_disptex with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_fpsnap.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_fpsnap with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_spurecomp.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_spurecomp with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_t115.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t115 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_t116.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t116 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_t120.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t120 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\update_manifest_t121.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t121 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\t123rc18\update_manifest_t123rc18.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t123rc18 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\t124\update_manifest_t124.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t124 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\t125\update_manifest_t125.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t125 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\t126\update_manifest_t126.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t126 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\t127\update_manifest_t127.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t127 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\update_manifest_t122.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t122 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\update_manifest_t122hdr.py` | not run (syntax ok) | none | no self-test on a known case | add test_update_manifest_t122hdr with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_cellAudio.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_cellaudio with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_dbprof.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_dbprof with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_disptex.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_disptex with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_fpsnap.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_fpsnap with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_immdraw.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_immdraw with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_lv2_register.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_lv2_register with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_rsx.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_rsx with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_spuq.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_spuq with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_spurecomp.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_spurecomp with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t115.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t115 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t116.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t116 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t120.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t120 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t121.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t121 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t122.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t122 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t122hdr.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t122hdr with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t123rc18.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t123rc18 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t124.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t124 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t125.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t125 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t126.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t126 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t127.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t127 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t128.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t128 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\build_saud_t128g.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_build_saud_t128g with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\mk_t125.py` | not run (syntax ok) | none | no self-test on a known case | add test_mk_t125 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\mk_t126.py` | not run (syntax ok) | none | no self-test on a known case | add test_mk_t126 with a small known case |
| `SAUD_Universal_Recomp\runtime_layer\relink_npua80480_t114.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_relink_npua80480_t114 with a small known case |
| `SAUD_Universal_Recomp\saud\autoconv.py` | yes (own test passed twice) | test_autoconv.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\autoconv_gui.py` | not run (syntax ok) | none | no self-test on a known case | add test_autoconv_gui with a small known case |
| `SAUD_Universal_Recomp\saud\builder.py` | starts (--help only) | none | no self-test on a known case | add test_builder with a small known case |
| `SAUD_Universal_Recomp\saud\link_verifier.py` | yes (own test passed twice) | test_link_verifier.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\pipeline.py` | yes (own test passed twice) | test_pipeline.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\pkg.py` | not run (syntax ok) | none | no self-test on a known case | add test_pkg with a small known case |
| `SAUD_Universal_Recomp\saud\sjlj_pass.py` | not run (syntax ok) | none | no self-test on a known case | add test_sjlj_pass with a small known case |
| `SAUD_Universal_Recomp\saud\toolchain.py` | starts (--help only) | none | no self-test on a known case | add test_toolchain with a small known case |
| `SAUD_Universal_Recomp\saud\turbo.py` | not run (syntax ok) | none | no self-test on a known case | add test_turbo with a small known case |
| `SAUD_Universal_Recomp\SAUD_Link_Verifier.vbs` | not run | none | no self-test on a known case | add test_saud_link_verifier with a small known case |
| `SAUD_Universal_Recomp\SAUD_PS3_AutoConverter.bat` | not run | none | no self-test on a known case | add test_saud_ps3_autoconverter with a small known case |
| `SAUD_Universal_Recomp\SAUD_PS3_AutoConverter.vbs` | not run | none | no self-test on a known case | add test_saud_ps3_autoconverter with a small known case |
| `sfauto\tools\first_connection_game_partswitch\make_demo.py` | not run (syntax ok) | none | no self-test on a known case | add test_make_demo with a small known case |
| `SAUD_Universal_Recomp\BCES00301\BCES00301\PLAY_BCES00301.bat` | not run | none | no self-test on a known case | add test_play_bces00301 with a small known case |
| `SAUD_Universal_Recomp\BCES00301\boot_ab.py` | not run (syntax ok) | none | no self-test on a known case | add test_boot_ab with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\run_cl.py` | not run (syntax ok) | none | no self-test on a known case | add test_run_cl with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\run_until_freeze.py` | not run (syntax ok) | none | no self-test on a known case | add test_run_until_freeze with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\run_summary.py` | yes (own test passed twice) | test_run_summary.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\inf2\run_current.py` | not run (syntax ok) | none | no self-test on a known case | add test_run_current with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\run_sjlj.py` | not run (syntax ok) | none | no self-test on a known case | add test_run_sjlj with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\run_sjlj_x.py` | not run (syntax ok) | none | no self-test on a known case | add test_run_sjlj_x with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\run_tests.bat` | not run | none | no self-test on a known case | add test_run_tests with a small known case |
| `SAUD_Universal_Recomp\BCES00301\open_gui_BCES00301.pyw` | not run (syntax ok) | none | no self-test on a known case | add test_open_gui_bces00301 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\PLAY_NPUA80480.bat` | not run | none | no self-test on a known case | add test_play_npua80480 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\keys_t127.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_keys_t127 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\movewin.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_movewin with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\movewin_t127.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_movewin_t127 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\sendkeys.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sendkeys with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\sendkeys2.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sendkeys2 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\sendkeys3.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sendkeys3 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\sendkeys3_t127.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sendkeys3_t127 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\t125_live_test.bat` | not run | none | no self-test on a known case | add test_t125_live_test with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\t126_live_test.bat` | not run | none | no self-test on a known case | add test_t126_live_test with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\t127_live_test.bat` | not run | none | no self-test on a known case | add test_t127_live_test with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\keys.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_keys with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\run_ab_paused.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_ab_paused with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\run_abp_series.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_abp_series with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\run_measure.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_measure with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\run_measure_h.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_measure_h with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\run_phase2.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_phase2 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\run_scene.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_scene with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\t128_run.bat` | not run | none | no self-test on a known case | add test_t128_run with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t130_test\run_t130.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_t130 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t130_test\t130_run.bat` | not run | none | no self-test on a known case | add test_t130_run with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run2.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run2 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run_dbprof.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_dbprof with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run_spurecomp.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_spurecomp with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run_t114.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_t114 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run_t114_boxcopy_check.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_t114_boxcopy_check with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run_t120.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_t120 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run_t121.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_t121 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\live_run_t123.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_t123 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\live_run_t123rc18.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_t123rc18 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\live_run_t124.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_live_run_t124 with a small known case |
| `SAUD_Universal_Recomp\saud\fast_bot.py` | yes (own test passed twice) | test_fast_bot.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\play_session.py` | starts (--help only) | none | no self-test on a known case | add test_play_session with a small known case |
| `sfauto\tools\attr1_scope_replay.py` | not run (syntax ok) | none | no self-test on a known case | add test_attr1_scope_replay with a small known case |
| `sfauto\tools\first_connection_game_partswitch\redfix\RUN_REDFIX.bat` | not run | none | no self-test on a known case | add test_run_redfix with a small known case |
| `sfauto\tools\first_connection_game_partswitch\RUN_TESTS.bat` | not run | none | no self-test on a known case | add test_run_tests with a small known case |
| `sfauto\tools\first_connection_game_partswitch\START_DEMO.bat` | not run | none | no self-test on a known case | add test_start_demo with a small known case |
| `sfauto\tools\saud_recovery\audio\TRY_DEMO.bat` | not run | none | no self-test on a known case | add test_try_demo with a small known case |
| `sfauto\tools\saud_recovery\rsx\TRY_DEMO.bat` | not run | none | no self-test on a known case | add test_try_demo with a small known case |
| `sfauto\tools\saud_recovery\run_audio_compare.py` | not run (syntax ok) | none | no self-test on a known case | add test_run_audio_compare with a small known case |
| `sfauto\tools\saud_replay.py` | starts (--help only) | none | no self-test on a known case | add test_saud_replay with a small known case |
| `sfauto\tools\sf_admin_broker.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sf_admin_broker with a small known case |
| `sfauto\tools\sf_autowin.py` | starts (--help only) | none | no self-test on a known case | add test_sf_autowin with a small known case |
| `sfauto\tools\sf_battle_bench.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_battle_bench with a small known case |
| `sfauto\tools\sf_battle_bench_nohk.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_battle_bench_nohk with a small known case |
| `sfauto\tools\sf_controls_lab.py` | starts (--help only) | none | no self-test on a known case | add test_sf_controls_lab with a small known case |
| `sfauto\tools\sf_crowd_ab.py` | starts (--help only) | none | no self-test on a known case | add test_sf_crowd_ab with a small known case |
| `sfauto\tools\sf_crowd_ab_nohk.py` | starts (--help only) | none | no self-test on a known case | add test_sf_crowd_ab_nohk with a small known case |
| `sfauto\tools\sf_hotkey.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sf_hotkey with a small known case |
| `sfauto\tools\sf_kbm_test.py` | starts (--help only) | none | no self-test on a known case | add test_sf_kbm_test with a small known case |
| `sfauto\tools\sf_live_quality.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sf_live_quality with a small known case |
| `sfauto\tools\sf_live_quality2.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sf_live_quality2 with a small known case |
| `sfauto\tools\sf_mission_sweep.py` | starts (--help only) | none | no self-test on a known case | add test_sf_mission_sweep with a small known case |
| `sfauto\tools\sf_missionsel.py` | NO | none | inventory check failed: TypeError: %X format: an integer is required, not dict | see the detail |
| `sfauto\tools\sf_mousemove.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sf_mousemove with a small known case |
| `sfauto\tools\sf_pipeline.py` | starts (--help only) | none | no self-test on a known case | add test_sf_pipeline with a small known case |
| `sfauto\tools\sf_quests.py` | starts (--help only) | none | no self-test on a known case | add test_sf_quests with a small known case |
| `sfauto\tools\sf_sampler.py` | starts (--help only) | none | no self-test on a known case | add test_sf_sampler with a small known case |
| `sfauto\tools\sf_session.py` | starts (--help only) | none | no self-test on a known case | add test_sf_session with a small known case |
| `sfauto\tools\sf_settings_test.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_settings_test with a small known case |
| `sfauto\tools\sf_village_npcs.py` | starts (--help only) | none | no self-test on a known case | add test_sf_village_npcs with a small known case |
| `sfauto\tools\sf_vpad.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_vpad with a small known case |
| `sfauto\tools\sf_winkey.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_sf_winkey with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\guest_peek.py` | yes (own test passed twice) | test_guest_peek.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\smc_owner.py` | starts (--help only) | none | no self-test on a known case | add test_smc_owner with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\sync_peek.py` | yes (own test passed twice) | test_sync_peek.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\inf2\lift_raw_spu.py` | not run (syntax ok) | none | no self-test on a known case | add test_lift_raw_spu with a small known case |
| `SAUD_Universal_Recomp\BCES00301\inf2\mask_fp.py` | not run (syntax ok) | none | no self-test on a known case | add test_mask_fp with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\jobtl.py` | not run (syntax ok) | none | no self-test on a known case | add test_jobtl with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t130_work\dis.py` | not run (syntax ok) | none | no self-test on a known case | add test_dis with a small known case |
| `SAUD_Universal_Recomp\saud\hangdump.py` | yes (own test passed twice) | test_hangdump.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\hoststack.py` | starts (--help only) | none | no self-test on a known case | add test_hoststack with a small known case |
| `SAUD_Universal_Recomp\saud\spu_jobs.py` | not run (syntax ok) | none | no self-test on a known case | add test_spu_jobs with a small known case |
| `SAUD_Universal_Recomp\saud\spu_overlay.py` | not run (syntax ok) | none | no self-test on a known case | add test_spu_overlay with a small known case |
| `SAUD_Universal_Recomp\saud\spu_wws_jobmods.py` | starts (--help only) | none | no self-test on a known case | add test_spu_wws_jobmods with a small known case |
| `sfauto\tools\lr_diff.py` | starts (--help only) | none | no self-test on a known case | add test_lr_diff with a small known case |
| `sfauto\tools\sf_devmap_analyze.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_devmap_analyze with a small known case |
| `sfauto\tools\sf_devmem.py` | starts (--help only) | none | no self-test on a known case | add test_sf_devmem with a small known case |
| `sfauto\tools\sf_devwalk.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_devwalk with a small known case |
| `sfauto\tools\sf_ghidra_spu.py` | starts (--help only) | none | no self-test on a known case | add test_sf_ghidra_spu with a small known case |
| `sfauto\tools\sf_posfind.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_posfind with a small known case |
| `sfauto\tools\sf_stall_report.py` | starts (--help only) | none | no self-test on a known case | add test_sf_stall_report with a small known case |
| `sfauto\tools\sf_sync_replay.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_sync_replay with a small known case |
| `sfauto\tools\sf_units.py` | starts (--help only) | none | no self-test on a known case | add test_sf_units with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\meshmath.py` | yes (own test passed twice) | test_meshmath.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\rdc_dump_worker.py` | not run (syntax ok) | none | no self-test on a known case | add test_rdc_dump_worker with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\rdc_run.py` | yes (own test passed twice) | test_rdc_run.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\rdc_scan_worker.py` | not run (syntax ok) | none | no self-test on a known case | add test_rdc_scan_worker with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\runs\cl1j_rdc1\export\gcm_capture_export\_qrd_script.py` | not run (syntax ok) | none | no self-test on a known case | add test__qrd_script with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\runs\cl1j_rdc1\export_pix\gcm_capture_export\_qrd_script.py` | not run (syntax ok) | none | no self-test on a known case | add test__qrd_script with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\runs\cl1k_rdc1\export\gcm_capture_export\_qrd_script.py` | not run (syntax ok) | none | no self-test on a known case | add test__qrd_script with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\psarc_find.py` | yes (own test passed twice) | test_psarc_find.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\vtx_format_tester.py` | yes (own test passed twice) | test_vtx_format_tester.py: pass |  |  |
| `SAUD_Universal_Recomp\export_shadowmap.py` | not run (syntax ok) | none | no self-test on a known case | add test_export_shadowmap with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\mstats.py` | not run (syntax ok) | none | no self-test on a known case | add test_mstats with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\pdiff.py` | not run (syntax ok) | none | no self-test on a known case | add test_pdiff with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\pgap.py` | not run (syntax ok) | none | no self-test on a known case | add test_pgap with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\t120\drawms.py` | not run (syntax ok) | none | no self-test on a known case | add test_drawms with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\t120\metrics_t120.py` | not run (syntax ok) | none | no self-test on a known case | add test_metrics_t120 with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\t121\metrics_t121.py` | not run (syntax ok) | none | no self-test on a known case | add test_metrics_t121 with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\rpcs3_ref_t122hdr.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_rpcs3_ref_t122hdr with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\t127\precheck_t127.py` | not run (syntax ok) | none | no self-test on a known case | add test_precheck_t127 with a small known case |
| `SAUD_Universal_Recomp\pixhist.py` | not run (syntax ok) | none | no self-test on a known case | add test_pixhist with a small known case |
| `SAUD_Universal_Recomp\quad33491.py` | not run (syntax ok) | none | no self-test on a known case | add test_quad33491 with a small known case |
| `SAUD_Universal_Recomp\rdc_burst.py` | not run (syntax ok) | none | no self-test on a known case | add test_rdc_burst with a small known case |
| `SAUD_Universal_Recomp\saud\gfxaudit.py` | starts (--help only) | none | no self-test on a known case | add test_gfxaudit with a small known case |
| `SAUD_Universal_Recomp\tools\fps_detect.py` | starts (--help only) | none | no self-test on a known case | add test_fps_detect with a small known case |
| `sfauto\tools\frame_monitor\frame_monitor.py` | starts (--help only) | none | no self-test on a known case | add test_frame_monitor with a small known case |
| `sfauto\tools\frame_monitor\START_frame_monitor.bat` | not run | none | no self-test on a known case | add test_start_frame_monitor with a small known case |
| `sfauto\tools\imgdiff.py` | starts (--help only) | none | no self-test on a known case | add test_imgdiff with a small known case |
| `sfauto\tools\out\shadow_1807trace_20261128-132744_frame9676_export\_qrd_script.py` | not run (syntax ok) | none | no self-test on a known case | add test__qrd_script with a small known case |
| `sfauto\tools\out\ui_textures\scoped_1810_20261128-212952_frame5075_tex\_script.py` | not run (syntax ok) | none | no self-test on a known case | add test__script with a small known case |
| `sfauto\tools\out\well_9676_codex\building_probes.py` | not run (syntax ok) | none | no self-test on a known case | add test_building_probes with a small known case |
| `sfauto\tools\out\well_9676_codex\depth_format.py` | not run (syntax ok) | none | no self-test on a known case | add test_depth_format with a small known case |
| `sfauto\tools\out\well_9676_codex\depth_write_probe.py` | not run (syntax ok) | none | no self-test on a known case | add test_depth_write_probe with a small known case |
| `sfauto\tools\out\well_9676_codex\match_well_triangles.py` | not run (syntax ok) | none | no self-test on a known case | add test_match_well_triangles with a small known case |
| `sfauto\tools\out\well_9676_codex\occlusion_probe.py` | not run (syntax ok) | none | no self-test on a known case | add test_occlusion_probe with a small known case |
| `sfauto\tools\out\well_9676_codex\palette_check.py` | not run (syntax ok) | none | no self-test on a known case | add test_palette_check with a small known case |
| `sfauto\tools\out\well_9676_codex\postvs.py` | not run (syntax ok) | none | no self-test on a known case | add test_postvs with a small known case |
| `sfauto\tools\out\well_9676_codex\shadow_1807trace_20261128-132744_frame9676_export\_qrd_script.py` | not run (syntax ok) | none | no self-test on a known case | add test__qrd_script with a small known case |
| `sfauto\tools\out\well_9676_codex\trace_transforms.py` | not run (syntax ok) | none | no self-test on a known case | add test_trace_transforms with a small known case |
| `sfauto\tools\rdc_capture_burst.py` | not run (syntax ok) | none | no self-test on a known case | add test_rdc_capture_burst with a small known case |
| `sfauto\tools\rdc_export.py` | starts (--help only) | none | no self-test on a known case | add test_rdc_export with a small known case |
| `sfauto\tools\rdc_launch_attr1.py` | not run (syntax ok) | none | no self-test on a known case | add test_rdc_launch_attr1 with a small known case |
| `sfauto\tools\rdc_launch_scoped.py` | not run (syntax ok) | none | no self-test on a known case | add test_rdc_launch_scoped with a small known case |
| `sfauto\tools\rdc_passes.py` | starts (--help only) | none | no self-test on a known case | add test_rdc_passes with a small known case |
| `sfauto\tools\rdc_ui_textures.py` | starts (--help only) | none | no self-test on a known case | add test_rdc_ui_textures with a small known case |
| `sfauto\tools\saud_recovery\casters_vs_receivers.py` | not run (syntax ok) | none | no self-test on a known case | add test_casters_vs_receivers with a small known case |
| `sfauto\tools\saud_recovery\rsx\rsx_recovery.py` | starts (--help only) | none | no self-test on a known case | add test_rsx_recovery with a small known case |
| `sfauto\tools\saud_recovery\saud_rsx_adapter.py` | yes (own test passed twice) | test_saud_rsx_adapter.py: pass |  |  |
| `sfauto\tools\scene_diff.py` | starts (--help only) | none | no self-test on a known case | add test_scene_diff with a small known case |
| `sfauto\tools\sf_crowd_profile.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_crowd_profile with a small known case |
| `sfauto\tools\sf_fps_measure.py` | starts (--help only) | none | no self-test on a known case | add test_sf_fps_measure with a small known case |
| `sfauto\tools\sf_frame_budget.py` | starts (--help only) | none | no self-test on a known case | add test_sf_frame_budget with a small known case |
| `sfauto\tools\sf_shader_bench.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_shader_bench with a small known case |
| `sfauto\tools\sf_vs_flow.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_vs_flow with a small known case |
| `sfauto\tools\sf_vs_linearize.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_vs_linearize with a small known case |
| `sfauto\tools\shadow_pass.py` | starts (--help only) | none | no self-test on a known case | add test_shadow_pass with a small known case |
| `sfauto\tools\shadow_replay.py` | not run (syntax ok) | none | no self-test on a known case | add test_shadow_replay with a small known case |
| `SAUD_Universal_Recomp\saud\function_finder.py` | starts (--help only) | none | no self-test on a known case | add test_function_finder with a small known case |
| `SAUD_Universal_Recomp\t128h_work\callers.py` | not run (syntax ok) | none | no self-test on a known case | add test_callers with a small known case |
| `sfauto\tools\callers.py` | starts (--help only) | none | no self-test on a known case | add test_callers with a small known case |
| `sfauto\tools\first_connection_game\fcg_app.pyw` | starts (--help only) | none | no self-test on a known case | add test_fcg_app with a small known case |
| `sfauto\tools\first_connection_game\fcg_engine.py` | starts (--help only) | none | no self-test on a known case | add test_fcg_engine with a small known case |
| `sfauto\tools\first_connection_game\make_demo.py` | not run (syntax ok) | none | no self-test on a known case | add test_make_demo with a small known case |
| `sfauto\tools\first_connection_game\redfix\fcg_redfix.py` | starts (--help only) | none | no self-test on a known case | add test_fcg_redfix with a small known case |
| `sfauto\tools\first_connection_game\redfix\RUN_REDFIX.bat` | not run | none | no self-test on a known case | add test_run_redfix with a small known case |
| `sfauto\tools\first_connection_game\RUN_TESTS.bat` | not run | none | no self-test on a known case | add test_run_tests with a small known case |
| `sfauto\tools\first_connection_game\START_DEMO.bat` | not run | none | no self-test on a known case | add test_start_demo with a small known case |
| `sfauto\tools\first_connection_game\START_FCG.bat` | not run | none | no self-test on a known case | add test_start_fcg with a small known case |
| `sfauto\tools\first_connection_game\test_fcg.py` | not run (syntax ok) | none | no self-test on a known case | add test_test_fcg with a small known case |
| `sfauto\tools\first_connection_game_partswitch\fcg_app.pyw` | starts (--help only) | none | no self-test on a known case | add test_fcg_app with a small known case |
| `sfauto\tools\first_connection_game_partswitch\fcg_engine.py` | starts (--help only) | none | no self-test on a known case | add test_fcg_engine with a small known case |
| `sfauto\tools\first_connection_game_partswitch\fcg_partswitch.py` | starts (--help only) | none | no self-test on a known case | add test_fcg_partswitch with a small known case |
| `sfauto\tools\first_connection_game_partswitch\redfix\fcg_redfix.py` | starts (--help only) | none | no self-test on a known case | add test_fcg_redfix with a small known case |
| `sfauto\tools\first_connection_game_partswitch\START_FCG.bat` | not run | none | no self-test on a known case | add test_start_fcg with a small known case |
| `sfauto\tools\first_connection_game_partswitch\test_fcg.py` | not run (syntax ok) | none | no self-test on a known case | add test_test_fcg with a small known case |
| `sfauto\tools\out\coverage\_cov_to_en.py` | not run (syntax ok) | none | no self-test on a known case | add test__cov_to_en with a small known case |
| `sfauto\tools\sf_coverage.py` | starts (--help only) | none | no self-test on a known case | add test_sf_coverage with a small known case |
| `sfauto\tools\sf_explorer.py` | starts (--help only) | none | no self-test on a known case | add test_sf_explorer with a small known case |
| `sfauto\tools\sf_native_coverage.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_native_coverage with a small known case |
| `sfauto\tools\sf_recording_coverage.py` | starts (--help only) | none | no self-test on a known case | add test_sf_recording_coverage with a small known case |
| `SAUD_Universal_Recomp\BCES00301\cl1\rdc\draw_wire.py` | yes (own test passed twice) | test_draw_wire.py: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\annotate_shot.ps1` | yes (own test passed twice) | test_annotate_shot.ps1: pass |  |  |
| `SAUD_Universal_Recomp\BCES00301\cl1\tools\contact_sheet.py` | yes (own test passed twice) | test_contact_sheet.py: pass |  |  |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\cap_screen.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_cap_screen with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t125_test\shot_t127.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_shot_t127 with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\cap_screen.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_cap_screen with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\shot.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_shot with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\t120\shotframes.py` | not run (syntax ok) | none | no self-test on a known case | add test_shotframes with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\t120\sidebyside.py` | not run (syntax ok) | none | no self-test on a known case | add test_sidebyside with a small known case |
| `SAUD_Universal_Recomp\patches_20261203\t121\sidebyside.py` | not run (syntax ok) | none | no self-test on a known case | add test_sidebyside with a small known case |
| `sfauto\tools\saud_recorder.pyw` | NO | test_saud_recorder.py: NOT A TEST | named test_*.py but needs command-line arguments (not a self-test) | rename or add a known-case test |
| `sfauto\tools\sf_wingrab.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_wingrab with a small known case |
| `SAUD_Universal_Recomp\profiles\strikeforce\make_fixdb_seed.py` | not run (syntax ok) | none | no self-test on a known case | add test_make_fixdb_seed with a small known case |
| `SAUD_Universal_Recomp\saud\__init__.py` | not run (syntax ok) | none | no self-test on a known case | add test___init__ with a small known case |
| `SAUD_Universal_Recomp\saud\__main__.py` | not run (syntax ok) | none | no self-test on a known case | add test___main__ with a small known case |
| `SAUD_Universal_Recomp\saud\features.py` | starts (--help only) | none | no self-test on a known case | add test_features with a small known case |
| `SAUD_Universal_Recomp\saud\fixdb.py` | yes (own test passed twice) | test_fixdb.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\fixlib.py` | yes (own test passed twice) | test_fixlib.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\fixmemory.py` | starts (--help only) | none | no self-test on a known case | add test_fixmemory with a small known case |
| `SAUD_Universal_Recomp\saud\formal.py` | starts (--help only) | none | no self-test on a known case | add test_formal with a small known case |
| `SAUD_Universal_Recomp\saud\knowledge.py` | yes (own test passed twice) | test_knowledge.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\local_ai.py` | yes (own test passed twice) | test_local_ai.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\profile.py` | starts (--help only) | none | no self-test on a known case | add test_profile with a small known case |
| `SAUD_Universal_Recomp\saud\prompts.py` | starts (--help only) | none | no self-test on a known case | add test_prompts with a small known case |
| `SAUD_Universal_Recomp\tools\load_trace_doctor\load_trace_doctor.py` | yes (own test passed twice) | test_load_trace_doctor.py: pass |  |  |
| `SAUD_Universal_Recomp\tools\load_trace_doctor\START_PARSE.bat` | not run | none | no self-test on a known case | add test_start_parse with a small known case |
| `SAUD_Universal_Recomp\tools\local_commit.py` | yes (own test passed twice) | test_local_commit.py: pass |  |  |
| `SAUD_Universal_Recomp\tools\make_tools_index.py` | yes (own test passed twice) | test_make_tools_index.py: pass |  |  |
| `sfauto\tools\audit_handlers.py` | starts (--help only) | none | no self-test on a known case | add test_audit_handlers with a small known case |
| `sfauto\tools\progress.py` | starts (--help only) | none | no self-test on a known case | add test_progress with a small known case |
| `sfauto\tools\recomp_doctor\bisect_orig\auto_bisect.py` | starts (--help only) | none | no self-test on a known case | add test_auto_bisect with a small known case |
| `sfauto\tools\recomp_doctor\bisect_orig\TRY_DEMO.bat` | not run | none | no self-test on a known case | add test_try_demo with a small known case |
| `sfauto\tools\recomp_doctor\orig\doctor.py` | yes (own test passed twice) | test_doctor.py: pass |  |  |
| `sfauto\tools\recomp_doctor\orig\TRY_DEMO.bat` | not run | none | no self-test on a known case | add test_try_demo with a small known case |
| `sfauto\tools\recomp_doctor\sf_doctor.py` | yes (own test passed twice) | test_sf_doctor.py: pass |  |  |
| `sfauto\tools\recomp_doctor\sf_regress.py` | starts (--help only) | none | no self-test on a known case | add test_sf_regress with a small known case |
| `sfauto\tools\recomp_doctor\validate_bisect.py` | not run (syntax ok) | none | no self-test on a known case | add test_validate_bisect with a small known case |
| `sfauto\tools\recomp_doctor\zip_peek.py` | starts (--help only) | none | no self-test on a known case | add test_zip_peek with a small known case |
| `sfauto\tools\sf_controls_audit.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_controls_audit with a small known case |
| `sfauto\tools\sf_hle_audit.py` | starts (--help only) | none | no self-test on a known case | add test_sf_hle_audit with a small known case |
| `sfauto\tools\sf_housekeeping.py` | starts (--help only) | none | no self-test on a known case | add test_sf_housekeeping with a small known case |
| `sfauto\tools\sf_mtc_report.py` | starts (--help only) | none | no self-test on a known case | add test_sf_mtc_report with a small known case |
| `sfauto\tools\sf_progress.py` | starts (--help only) | none | no self-test on a known case | add test_sf_progress with a small known case |
| `sfauto\tools\sf_watch_report.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_watch_report with a small known case |
| `SAUD_Universal_Recomp\NPUA80480\t128_test\inv_update.py` | not run (syntax ok) | none | no self-test on a known case | add test_inv_update with a small known case |
| `SAUD_Universal_Recomp\patches_20261204\t126\arabic_scan.py` | not run (syntax ok) | none | no self-test on a known case | add test_arabic_scan with a small known case |
| `SAUD_Universal_Recomp\saud\audio_tool.py` | yes (own test passed twice) | test_audio_tool.py: pass |  |  |
| `SAUD_Universal_Recomp\saud\inputdesign.py` | starts (--help only) | none | no self-test on a known case | add test_inputdesign with a small known case |
| `sfauto\tools\atrac-validator\atrac_validator.py` | starts (--help only) | none | no self-test on a known case | add test_atrac_validator with a small known case |
| `sfauto\tools\first_connection_game_partswitch\PARTSWITCH_TESTS.bat` | not run | none | no self-test on a known case | add test_partswitch_tests with a small known case |
| `sfauto\tools\out\repair_20261128\landmarks.py` | not run (syntax ok) | none | no self-test on a known case | add test_landmarks with a small known case |
| `sfauto\tools\out\repair_20261128\match_mix.py` | not run (syntax ok) | none | no self-test on a known case | add test_match_mix with a small known case |
| `sfauto\tools\out\vgm_compare_20261128\cmp.py` | not run (syntax ok) | none | no self-test on a known case | add test_cmp with a small known case |
| `sfauto\tools\saud_recovery\audio\audio_recovery.py` | yes (own test passed twice) | test_audio_recovery.py: pass |  |  |
| `sfauto\tools\saud_recovery\audio\demo_generate.py` | not run (syntax ok) | none | no self-test on a known case | add test_demo_generate with a small known case |
| `sfauto\tools\saud_recovery\explore_voice.py` | not run (syntax ok) | none | no self-test on a known case | add test_explore_voice with a small known case |
| `sfauto\tools\saud_recovery\saud_audio_adapter.py` | yes (own test passed twice) | test_saud_audio_adapter.py: pass |  |  |
| `sfauto\tools\sf_audio_check.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_audio_check with a small known case |
| `sfauto\tools\sf_linkdata.py` | starts (--help only) | none | no self-test on a known case | add test_sf_linkdata with a small known case |
| `sfauto\tools\sf_savegen.py` | starts (--help only) | none | no self-test on a known case | add test_sf_savegen with a small known case |
| `sfauto\tools\sf_voice_probe.py` | not run (syntax ok) | none | no self-test on a known case | add test_sf_voice_probe with a small known case |
| `sfauto\tools\voice_check.py` | not run (syntax ok) | none | no self-test on a known case | add test_voice_check with a small known case |
| `SAUD_Suite\SAUD_Local_AI.bat` | not run | none | no self-test on a known case | add test_saud_local_ai with a small known case |
| `SAUD_Suite\SAUD_Suite.bat` | not run | none | no self-test on a known case | add test_saud_suite with a small known case |
| `SAUD_Suite\saud_suite.py` | starts (--help only) | none | no self-test on a known case | add test_saud_suite with a small known case |
| `SAUD_Suite\tools\frame_score.py` | starts (--help only) | none | no self-test on a known case | add test_frame_score with a small known case |
| `SAUD_Suite\tools\local_ai_bridge.py` | not run (syntax ok) | none | no self-test on a known case | add test_local_ai_bridge with a small known case |
| `SAUD_Suite\tools\smart_queue.py` | starts (--help only) | none | no self-test on a known case | add test_smart_queue with a small known case |
| `SAUD_Suite\tools\smart_queue_salem.py` | starts (--help only) | none | no self-test on a known case | add test_smart_queue_salem with a small known case |
| `SAUD_Suite\tools\toc_check.py` | starts (--help only) | none | no self-test on a known case | add test_toc_check with a small known case |
| `SAUD_Suite\tools\sbr\sbr_compare.py` | starts (--help only) | none | no self-test on a known case | add test_sbr_compare with a small known case |
| `SAUD_Suite\tools\sbr\sbr_find_missing.py` | starts (--help only) | none | no self-test on a known case | add test_sbr_find_missing with a small known case |
| `sfauto\autotester\replay.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_replay with a small known case |
| `sfauto\autotester\lib\annotate.py` | NO | none | inventory check failed: ModuleNotFoundError: No module named 'arabic_reshaper' | see the detail |
| `sfauto\autotester\lib\coverage.py` | starts (--help only) | none | no self-test on a known case | add test_coverage with a small known case |
| `sfauto\autotester\lib\godmode.ps1` | NO | none | inventory check failed: Unexpected token 'ÙŠØª' in expression or statement. | see the detail |
| `sfauto\autotester\lib\movie_guard.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_movie_guard with a small known case |
| `sfauto\autotester\lib\npc_bot.ps1` | NO | none | inventory check failed: Unexpected token 'ÙŠØª' in expression or statement. | see the detail |
| `sfauto\autotester\lib\npc_bot.py` | not run (syntax ok) | none | no self-test on a known case | add test_npc_bot with a small known case |
| `sfauto\autotester\lib\pad_driver.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_pad_driver with a small known case |
| `sfauto\autotester\lib\shot.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_shot with a small known case |
| `sfauto\autotester\lib\tp_tool.ps1` | NO | none | inventory check failed: Unexpected token 'ÙŠØª' in expression or statement. | see the detail |
| `sfauto\autotester\lib\wait_idle.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_wait_idle with a small known case |
| `sfauto\checkpoint_hub\CHECKPOINT_HUB.bat` | not run | none | no self-test on a known case | add test_checkpoint_hub with a small known case |
| `sfauto\checkpoint_hub\cp_goto.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_cp_goto with a small known case |
| `sfauto\checkpoint_hub\cp_lib.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_cp_lib with a small known case |
| `sfauto\checkpoint_hub\cp_menu.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_cp_menu with a small known case |
| `sfauto\checkpoint_hub\cp_save.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_cp_save with a small known case |
| `sfauto\checkpoint_hub\field_scan.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_field_scan with a small known case |
| `sfauto\checkpoint_hub\selftest_offline.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_selftest_offline with a small known case |
| `sfauto\checkpoint_hub\tools\annotate.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_annotate with a small known case |
| `sfauto\checkpoint_hub\tools\cp_ledger.py` | not run (syntax ok) | none | no self-test on a known case | add test_cp_ledger with a small known case |
| `sfauto\checkpoint_hub\tools\dump_census.py` | not run (syntax ok) | none | no self-test on a known case | add test_dump_census with a small known case |
| `sfauto\checkpoint_hub\tools\field_diff.py` | not run (syntax ok) | none | no self-test on a known case | add test_field_diff with a small known case |
| `sfauto\checkpoint_hub\tools\mdguest.py` | not run (syntax ok) | none | no self-test on a known case | add test_mdguest with a small known case |
| `sfauto\checkpoint_hub\tools\stage_finder.py` | not run (syntax ok) | none | no self-test on a known case | add test_stage_finder with a small known case |
| `sfauto\rc17_staging\diagnostic_tools\audio_atrac_diag\audio_atrac_diag.py` | starts (--help only) | none | no self-test on a known case | add test_audio_atrac_diag with a small known case |
| `sfauto\rc17_staging\diagnostic_tools\display_mode_diag\display_mode_diag.py` | starts (--help only) | none | no self-test on a known case | add test_display_mode_diag with a small known case |
| `sfauto\rc17_staging\diagnostic_tools\frame_pacing_diag\frame_pacing_diag.py` | starts (--help only) | none | no self-test on a known case | add test_frame_pacing_diag with a small known case |
| `sfauto\rc17_staging\diagnostic_tools\hdr_readiness_diag\hdr_readiness_diag.py` | starts (--help only) | none | no self-test on a known case | add test_hdr_readiness_diag with a small known case |
| `sfauto\rc17_staging\diagnostic_tools\menu_style_consistency_diag\menu_style_consistency_diag.py` | starts (--help only) | none | no self-test on a known case | add test_menu_style_consistency_diag with a small known case |
| `sfauto\rc17_staging\diagnostic_tools\native_exit_button_diag\native_exit_button_diag.py` | starts (--help only) | none | no self-test on a known case | add test_native_exit_button_diag with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\at_common.py` | not run (syntax ok) | none | no self-test on a known case | add test_at_common with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\at_compare.py` | not run (syntax ok) | none | no self-test on a known case | add test_at_compare with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\at_recording.py` | not run (syntax ok) | none | no self-test on a known case | add test_at_recording with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\at_replay.py` | not run (syntax ok) | none | no self-test on a known case | add test_at_replay with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\engine_hle_list.py` | starts (--help only) | none | no self-test on a known case | add test_engine_hle_list with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\func_exam.py` | not run (syntax ok) | none | no self-test on a known case | add test_func_exam with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\hle_report.py` | not run (syntax ok) | none | no self-test on a known case | add test_hle_report with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\saud_autotester.py` | starts (--help only) | none | no self-test on a known case | add test_saud_autotester with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\SAUD_AutoTester_v1_0\out\run_tests_20261206.ps1` | not run (syntax ok) | none | no self-test on a known case | add test_run_tests_20261206 with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\frame_pacing_doctor_v1_0\saud\live_screen_capture.py` | starts (--help only) | none | no self-test on a known case | add test_live_screen_capture with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\frame_pacing_doctor_v1_0\saud\sw3z_to_doctor.py` | not run (syntax ok) | none | no self-test on a known case | add test_sw3z_to_doctor with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\frame_pacing_doctor_v1_0\SAUD_Frame_Pacing_Doctor\START_ANALYSIS.bat` | not run | none | no self-test on a known case | add test_start_analysis with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\frame_pacing_doctor_v1_0\SAUD_Frame_Pacing_Doctor\START_DEMO.bat` | not run | none | no self-test on a known case | add test_start_demo with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\frame_pacing_doctor_v1_0\SAUD_Frame_Pacing_Doctor\doctor.py` | starts (--help only) | none | no self-test on a known case | add test_doctor with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\frame_pacing_doctor_v1_0\SAUD_Frame_Pacing_Doctor\make_demo.py` | not run (syntax ok) | none | no self-test on a known case | add test_make_demo with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\diagnostics_v1_0\SAUD_Diagnostics_1.0\Run_Tests.bat` | not run | none | no self-test on a known case | add test_run_tests with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\diagnostics_v1_0\SAUD_Diagnostics_1.0\Start_Demo.bat` | not run | none | no self-test on a known case | add test_start_demo with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\diagnostics_v1_0\SAUD_Diagnostics_1.0\Start_Live_Watch.bat` | not run | none | no self-test on a known case | add test_start_live_watch with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\diagnostics_v1_0\SAUD_Diagnostics_1.0\mesh_check.py` | not run (syntax ok) | none | no self-test on a known case | add test_mesh_check with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\diagnostics_v1_0\SAUD_Diagnostics_1.0\radar.py` | starts (--help only) | none | no self-test on a known case | add test_radar with a small known case |
| `%SAUD_CODEX_DIR%\SAUD_PS3_AutoConverter_work\diagnostics_v1_0\SAUD_Diagnostics_1.0\adapters\publish_capture.py` | not run (syntax ok) | none | no self-test on a known case | add test_publish_capture with a small known case |
