# Water fix: before/after screenshots (2026-12-14)

These are screenshots from automated side-build runs of the blend-colour fix (RSX blend colour, methods 0x031C / 0x037C, and
`OMSetBlendFactor`), taken on the ship deck at about 98 s after launch, on 2026-12-14 (Kuwait time, UTC+3).
The runs are the side build described in `../../CLAUDE_FINDINGS_20261214_1647.md` (section 1). rc1 itself was not changed.

* **Fix ON:** the deck tiles are visible.
* **Fix OFF** (`SAUD_BLENDCOLOR_OFF=1`, the old behaviour in the same side build): the sea covers the deck.
* A slight residual glow remains.
* These images have **not yet been compared with RPCS3**.

| File | Size (bytes) | Pixels | What |
|---|---|---|---|
| `claude_after_fixON_4k_A4_098s_full.png` | 8613276 | 3840x2160 | fix ON, run A4, 4K, full frame |
| `claude_before_fixOFF_4k_B2_098s_full.png` | 8618800 | 3840x2160 | fix OFF, run B2, 4K, full frame |
| `claude_compare_4k_deck_098s_A4on_B2off.png` | 775336 | 1280x360 | 4K runs side by side: A4 (ON) and B2 (OFF) |
| `claude_after_fixON_A2_098s.png` | 1137410 | 1125x633 | fix ON, run A2 |
| `claude_before_fixOFF_B1_098s.png` | 1221854 | 1125x633 | fix OFF, run B1 |
| `claude_compare_deck_098s_A1_B1_A2_ref.png` | 1565755 | 2560x360 | runs A1 (ON), B1 (OFF), A2 (ON) and a reference panel, side by side |

The PNG files were checked again before upload: each contains only `IHDR`, `IDAT` and `IEND` chunks, with no text, EXIF or other metadata chunks.
The images are game frames and are published only as evidence of this side-build test.

## العربية (ملخص قصير)

لقطات من تشغيلات آلية لنسخة جانبية فيها إصلاح لون المزج الخاص بالماء، على سطح السفينة بعد حوالي 98 ثانية من التشغيل، بتاريخ 2026-12-14.
عند تشغيل الإصلاح (ON) تظهر بلاطات السطح، وعند إيقافه (OFF) يغطي البحر السطح. يبقى توهج خفيف، ولم تتم المقارنة مع RPCS3 بعد.
