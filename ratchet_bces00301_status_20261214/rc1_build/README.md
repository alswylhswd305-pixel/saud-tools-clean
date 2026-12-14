# rc1_build: the author's own build scripts and small sources for rc1

Read `../BUILD_RC1.md` first: it explains how these pieces fit together, in order. Personal paths were replaced by `<HOME>`.
Paths such as `<HOME>\Documents\Codex\ps3recomp-v020-test\...` and `<HOME>\SAUD_Strategic_Trial\...` are where the author's folders were;
change them to your own layout.

| Folder | Contents |
|---|---|
| `release_candidate/` | rc1 itself: `tools/` (`make_rc_src.py`, `compile_000.bat`, `compile_002.bat`, `link_rc.bat` and `.rsp`, `rc_orchestrate.ps1`), `PLAY_release_candidate.bat` (the run-time environment), `rc_summary.json` (the first 10-minute run), `rc_src_report.json`, `rc_status.txt` |
| `ratchet_build_20261211/` | g18471, the base build rc1 re-links: `link_side.bat`, `link.rsp` (126 objects), `PLAY_g18471_sound.bat`, `check_jt_vs_lifted.py`, `sha256_before.txt` |
| `inf2_wws1/` | the build tree recipe: `build_wws1.bat`, `build_wws3.bat`, `build_inf2e_env.bat`, `build_rl_objs.ps1`, `patch_wws3.py`, and `project/` (CMake project, `main.cpp`, HLE `.inc` files, `saud_link_order.txt.gz`) |
| `cl1/` | side-exe tooling: `build_side.bat`, `side_link.py` (+ test), the `cl1*_add.txt` lists, `run_cl.py`, `run_until_freeze.py`, small sources in `src/`, and `tools/` (hit-counter copy maker, RSX copy maker, lift helpers, samplers, with tests) |
| `runtime_layer/` | `MANIFEST.json` and the runtime-layer sources that could be verified (see `THIRD_PARTY_NOTICE.md`) |

Not here (legal): lifted game code, any object, library or exe, the shader cache, saves, game files, and the files listed in `../BUILD_RC1.md` section 7.
Licence: the author's own files are AGPL-3.0-or-later or the commercial licence (see the repository root); the ps3recomp-derived files keep MIT.
