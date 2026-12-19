# How to contribute to saud-tools-clean

Thank you for wanting to help. This page follows the contribution rules of Saud Hamad Alsuwaileh's `saud-tools` project.

## 1. What this project is
`saud-tools-clean` is a collection of tools, scripts and documents for analysing and turning PlayStation 3 games into PC
programs (SAUD Hub in `saud_hub/`, SAUD PS3 Forge in `saud_ps3_forge/`, the radar, audio tool and others). It is source code only.
There are no games here.

The author's own work is dual-licensed: GNU Affero General Public License v3.0 or later (see `LICENSE`), or a separate
commercial licence (see `COMMERCIAL-LICENSE.md` and `NOTICE.md`).

## 2. Ways to help
- **Test.** Run the tests (section 4) on your computer and report what fails. Linux, macOS and Windows reports are all useful.
- **Report a bug.** Open an issue. Say what you ran, what you expected, what happened, and paste the last lines of the log.
- **Improve the docs**, write a test for a tool that has none, or fix a small thing.
- **Translate** a document. Arabic is very welcome.

## 3. Rules (please read)
1. **Never upload game files.** No ISO, PKG, RAP, EDAT, SELF, ELF, EBOOT, SPRX, game saves, firmware or keys.
   Use your own legally dumped games on your own computer.
2. **No RPCS3 or other GPL code** copied into this repository. Code from MIT/BSD projects must keep its licence notice
   and be listed in `NOTICE.md`.
3. **No personal data.** No real names, e-mails, passwords, tokens, or paths like `C:\Users\<your name>\`.
   Use environment variables or relative paths.
4. **No big binaries.** Small text files only.
5. **Measured numbers only.** If you write "this is faster" or "this fixes it", say which command or log shows it.
   Function coverage is not a playable percentage.
6. Be kind. Short, clear messages are best.

## 4. Run the tests
You need Python 3.11 or newer. From the repository root:

```
python -m pip install pytest numpy pillow
python -m pytest -q -rs
```

Some tests need optional parts (for example `tkinter`, `psutil`, a C compiler) or the author's private local game files
(for example a decrypted `EBOOT_copy.elf` named through `SAUD_FORGE_DATA`). Those tests skip themselves with a reason when
the part is missing. A failure that is not a skip is a bug worth reporting.

SAUD PS3 Forge can be installed with `pip install -e .`, which adds the `saud-ps3-forge` command.

## 5. Send a change (pull request)
1. Fork the repository and make a branch.
2. Keep the change small and focused (one idea per pull request).
3. Run the tests. Add a test if you can.
4. Open a pull request and explain what and why in plain words.
5. By sending a contribution you accept `CLA.md`. This is what lets the project stay dual-licensed
   (AGPL-3.0-or-later for individuals and open source, plus a commercial licence for companies). You keep your copyright.

## 6. Questions
Open an issue with the label `question`.
