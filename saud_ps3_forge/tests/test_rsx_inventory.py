# Copyright (C) 2026 Saud Hamad Alsuwaileh (see NOTICE)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""rsx-inventory: synthetic ELF with an invented static command list, code-built method words and Cg program headers."""
import json, os, struct, subprocess, sys, tempfile, unittest

FORGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FORGE)
from forge import rsx_inventory as R, synth as S  # noqa: E402
from forge.elfio import Elf  # noqa: E402

SURF = 8 | (2 << 5) | (1 << 8) | (10 << 16) | (9 << 24)          # A8R8G8B8, Z24S8, PITCH, 1024x512
TEX_DXT1 = (0x86 << 8) | (2 << 4) | 1 | (10 << 16)                 # DXT1, 2D, location 1, 10 mips
TEX_F32 = ((0x9B | 0x20) << 8) | (2 << 4) | 1                       # W32_Z32_Y32_X32_FLOAT, linear
TEX_ARGB = (0x85 << 8) | (2 << 4) | 1


def cg(profile, n_insn):
    ucode = b"\x11" * (16 * n_insn)
    total = 36 + len(ucode)
    return struct.pack(">9I", profile, 6, total, 0, 0, 0, 0, len(ucode), 36) + ucode


def image(extra_data=b""):
    data = S.be32([0x00040208, SURF, 0x00041A04, TEX_DXT1, 0x00081A20, 0x00001000, TEX_F32]) + b"\0" * 12
    data += cg(7003, 4) + b"\0" * 4 + cg(7004, 2) + extra_data
    code = [S.lis(3, 0x0004), S.ori(3, 3, 0x1A44), S.lis(4, TEX_ARGB >> 16), S.ori(4, 4, TEX_ARGB & 0xFFFF),
            S.li(5, 1), S.BLR]
    return S.ppu_elf([(0x10000, S.be32(code), 5), (0x20000, data, 6)])


class TestInventory(unittest.TestCase):
    def setUp(self):
        self.sup, _ = R.load_support(None)
        self.res = R.inventory(Elf(data=image()), None, self.sup)

    def test_surface_and_textures_from_data(self):
        f = self.res["formats_found"]
        self.assertEqual(sorted(f["surface_color_formats"]), ["A8R8G8B8"])
        self.assertEqual(sorted(f["surface_depth_formats"]), ["Z24S8"])
        self.assertEqual(sorted(f["texture_formats"]), ["A8R8G8B8", "COMPRESSED_DXT1", "W32_Z32_Y32_X32_FLOAT"])
        self.assertEqual(f["texture_formats"]["COMPRESSED_DXT1"], ["0x00020008"])
        self.assertEqual(f["texture_formats"]["W32_Z32_Y32_X32_FLOAT"], ["0x00020010"])   # 2nd arg of TEXTURE_OFFSET(1)

    def test_code_built_method(self):
        code = [s for s in self.res["methods"] if s["source"] == "code"]
        self.assertEqual(len(code), 1)
        self.assertEqual((code[0]["name"], code[0]["vaddr"]), ("SET_TEXTURE_FORMAT(2)", "0x00010000"))
        self.assertEqual(code[0]["formats"][0][1]["format"], "A8R8G8B8")

    def test_shaders(self):
        sh = self.res["shaders"]
        self.assertEqual([(s["kind"], s["instructions"]) for s in sh], [("vertex", 4), ("fragment", 2)])
        self.assertTrue(all(s["vaddr"].startswith("0x0002") and s["file_offset"].startswith("0x") for s in sh))

    def test_exact_gap(self):
        gaps = self.res["unsupported_gaps"]
        self.assertEqual([(g["category"], g["format"], g["sites"]) for g in gaps],
                         [("texture_formats", "W32_Z32_Y32_X32_FLOAT", ["0x00020010"])])

    def test_no_gap_when_supported_and_no_false_positive(self):
        sup = {k: set(v) for k, v in self.sup.items()}
        sup["texture_formats"].add("W32_Z32_Y32_X32_FLOAT")
        noise = S.be32([0x12345678, 0x00041A04, 0x00000007, 0xDEADBEEF, 0x00001B5B, 0xFFFFFFFF, 0, 0])
        res = R.inventory(Elf(data=image(noise)), None, sup)
        self.assertEqual(res["unsupported_gaps"], [])
        self.assertEqual(res["counts"]["vertex_programs"], 1)       # the bogus 0x1B5B header is rejected
        self.assertEqual(res["counts"]["format_sites"], 4)

    def test_cli_with_json_support_list(self):
        with tempfile.TemporaryDirectory() as td:
            ep, sp, out = os.path.join(td, "t.elf"), os.path.join(td, "sup.json"), os.path.join(td, "out")
            with open(ep, "wb") as f:
                f.write(image())
            with open(sp, "w") as f:
                json.dump({"texture_formats": ["A8R8G8B8"], "surface_color_formats": ["A8R8G8B8"],
                           "surface_depth_formats": ["Z24S8"], "shader_profiles": ["sce_vp_rsx"]}, f)
            p = subprocess.run([sys.executable, "-B", "-m", "forge", "rsx-inventory", "--elf", ep, "--supported", sp, "--out", out],
                               cwd=FORGE, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout)["unsupported_gaps"], 3)   # DXT1, W32 float, sce_fp_rsx
            with open(os.path.join(out, "rsx_inventory.md")) as f:
                self.assertIn("shader_profiles sce_fp_rsx", f.read())


if __name__ == "__main__":
    unittest.main()
