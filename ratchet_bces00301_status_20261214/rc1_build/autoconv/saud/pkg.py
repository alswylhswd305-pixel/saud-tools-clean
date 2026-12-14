"""saud.pkg -- PS3 PKG (PSN package) reader and extractor, plus RAP license file helpers.

Used by saud.autoconv when the chosen game is a .pkg file (or a folder that holds one):

  * read_pkg_header(path)          header fields (content id, title id, data offset/size, item count)
  * extract_pkg(path, dest, ...)   decrypts the PKG container (file table + files) into dest/<TITLE_ID>/,
                                   the PSN HDD game layout: PARAM.SFO, ICON0.PNG, USRDIR/EBOOT.BIN, ...
  * find_rap_files(...)            .rap license files beside a .pkg / game folder (or in an exdata subfolder)
  * install_raps(raps, exdata)     copies them (never overwriting) into an exdata folder so the NPDRM EBOOT.BIN can be
                                   decrypted by the owner's RPCS3 ('rpcs3 --decrypt' reads dev_hdd0/home/<user>/exdata)

PKG container format (public, see psdevwiki.com/ps3/PKG_files): big-endian header; the data area is encrypted with
AES-128-CTR (retail, release type 0x8000) using the public PS3 PKG key and the 16-byte IV from header offset 0x70, the
counter being IV + (offset_in_data / 16). Debug packages (release type 0x0000) use the SHA-1 keystream built from the
QA digest at 0x60. Only the container is decrypted here: EBOOT.BIN / SDAT / EDAT stay NPDRM-encrypted exactly as the
package stores them (the 'decrypt' stage handles EBOOT.BIN).

AES: the 'cryptography' package when it is installed (fast, OpenSSL); otherwise a small pure-Python AES-128 (slow:
fine for small packages; a progress line explains it). Standard library only otherwise. The source .pkg is opened
read-only; output goes only to dest; nothing is ever deleted.
"""
import hashlib, json, os, re, shutil, struct, time

PKG_MAGIC = b"\x7fPKG"
PS3_PKG_KEY = bytes.fromhex("2E7B71D7C9C9A14EA3221F188828B8F8")
RELEASE_RETAIL, RELEASE_DEBUG = 0x8000, 0x0000
PLATFORM_PS3, PLATFORM_PSP_VITA = 1, 2
ENTRY_NPDRM, ENTRY_NPDRMEDAT, ENTRY_REGULAR, ENTRY_FOLDER, ENTRY_SDAT = 1, 2, 3, 4, 9
DONE_MARKER = ".saud_pkg_extract.json"      # <dest_root>/<TITLE_ID>.saud_pkg_extract.json
CONTENT_ID_RE = re.compile(r"^[A-Z]{2}[0-9]{4}-[A-Z]{4}[0-9]{5}_[0-9]{2}-[A-Z0-9_]{16}$")
CHUNK = 8 << 20


class PkgError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------------- AES-128
def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def _make_tables():
    sbox = [0] * 256
    p = q = 1
    while True:                     # multiplicative inverse via generator 3, then the affine transform
        p = p ^ _xtime(p)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    t0 = [0] * 256
    for i in range(256):
        s = sbox[i]; s2 = _xtime(s) & 0xFF; s3 = s2 ^ s
        t0[i] = (s2 << 24) | (s << 16) | (s << 8) | s3
    rot = lambda v, n: ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF
    return sbox, t0, [rot(v, 8) for v in t0], [rot(v, 16) for v in t0], [rot(v, 24) for v in t0]


_SBOX = _T0 = _T1 = _T2 = _T3 = None


class PyAES128:
    """minimal pure-Python AES-128 block encryption (FIPS-197), used only when 'cryptography' is missing"""
    def __init__(self, key):
        global _SBOX, _T0, _T1, _T2, _T3
        if _SBOX is None:
            _SBOX, _T0, _T1, _T2, _T3 = _make_tables()
        if len(key) != 16:
            raise ValueError("AES-128 needs a 16-byte key")
        w = list(struct.unpack(">4I", key))
        rcon = 1
        for i in range(4, 44):
            t = w[i - 1]
            if i % 4 == 0:
                t = ((t << 8) | (t >> 24)) & 0xFFFFFFFF
                t = (_SBOX[t >> 24] << 24) | (_SBOX[(t >> 16) & 255] << 16) | (_SBOX[(t >> 8) & 255] << 8) | _SBOX[t & 255]
                t ^= rcon << 24
                rcon = _xtime(rcon) & 0xFF
            w.append(w[i - 4] ^ t)
        self.rk = w

    def encrypt_block(self, block):
        rk, S, T0, T1, T2, T3 = self.rk, _SBOX, _T0, _T1, _T2, _T3
        s0, s1, s2, s3 = struct.unpack(">4I", block)
        s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
        k = 4
        for _ in range(9):
            t0 = T0[s0 >> 24] ^ T1[(s1 >> 16) & 255] ^ T2[(s2 >> 8) & 255] ^ T3[s3 & 255] ^ rk[k]
            t1 = T0[s1 >> 24] ^ T1[(s2 >> 16) & 255] ^ T2[(s3 >> 8) & 255] ^ T3[s0 & 255] ^ rk[k + 1]
            t2 = T0[s2 >> 24] ^ T1[(s3 >> 16) & 255] ^ T2[(s0 >> 8) & 255] ^ T3[s1 & 255] ^ rk[k + 2]
            t3 = T0[s3 >> 24] ^ T1[(s0 >> 16) & 255] ^ T2[(s1 >> 8) & 255] ^ T3[s2 & 255] ^ rk[k + 3]
            s0, s1, s2, s3 = t0, t1, t2, t3; k += 4
        out = []
        for a, b, c, d, r in ((s0, s1, s2, s3, rk[40]), (s1, s2, s3, s0, rk[41]), (s2, s3, s0, s1, rk[42]),
                              (s3, s0, s1, s2, rk[43])):
            out.append(((S[a >> 24] << 24) | (S[(b >> 16) & 255] << 16) | (S[(c >> 8) & 255] << 8) | S[d & 255]) ^ r)
        return struct.pack(">4I", *out)


def aes_backend():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: F401
        return "cryptography"
    except Exception:
        return "pure-python"


def _xor(data, ks):
    n = len(data)
    return (int.from_bytes(data, "big") ^ int.from_bytes(ks[:n], "big")).to_bytes(n, "big")


class Keystream:
    """decrypts the PKG data area at any offset (relative to data_offset)"""
    def __init__(self, release_type, iv, qa_digest, backend=None):
        self.release_type = release_type
        self.iv = int.from_bytes(iv, "big")
        self.qa = qa_digest
        self.backend = backend or aes_backend()
        self._py = None

    def _ctr_blocks(self, first_block, nblocks):
        if self.release_type == RELEASE_DEBUG:
            base = self.qa[0:8] * 2 + self.qa[8:16] * 2 + b"\0" * 0x18
            return b"".join(hashlib.sha1(base + struct.pack(">Q", first_block + i)).digest()[:16] for i in range(nblocks))
        if self._py is None:
            self._py = PyAES128(PS3_PKG_KEY)
        enc = self._py.encrypt_block
        c = self.iv + first_block
        return b"".join(enc(((c + i) & ((1 << 128) - 1)).to_bytes(16, "big")) for i in range(nblocks))

    def decrypt(self, offset, data):
        """data = the encrypted bytes found at data area offset 'offset'"""
        if not data:
            return b""
        first, skip = divmod(offset, 16)
        if self.release_type != RELEASE_DEBUG and self.backend == "cryptography":
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            ctr = ((self.iv + first) & ((1 << 128) - 1)).to_bytes(16, "big")
            d = Cipher(algorithms.AES(PS3_PKG_KEY), modes.CTR(ctr)).decryptor()
            return d.update(b"\0" * skip + data)[skip:]
        nblocks = (skip + len(data) + 15) // 16
        return _xor(data, self._ctr_blocks(first, nblocks)[skip:])

    encrypt = decrypt     # CTR / XOR keystream: the same operation (used by tests to build synthetic packages)


# ---------------------------------------------------------------------------------------------------------- header
def is_pkg_file(path):
    try:
        if not (path and os.path.isfile(path) and path.lower().endswith(".pkg")):
            return False
        with open(path, "rb") as f:
            return f.read(4) == PKG_MAGIC
    except OSError:
        return False


def title_id_from_content_id(cid):
    """'UP9000-NPUA80480_00-INFAMOUS00000000' -> 'NPUA80480'"""
    return cid[7:16] if len(cid) >= 16 and cid[6] == "-" else ""


def read_pkg_header(path):
    with open(path, "rb") as f:
        h = f.read(0xC0)
    if len(h) < 0xC0 or h[:4] != PKG_MAGIC:
        raise PkgError("not a PS3 PKG file (no 7F 'PKG' magic)")
    rel, plat, meta_off, meta_cnt, meta_size, items, total, data_off, data_size = struct.unpack_from(">HHIIIIQQQ", h, 4)
    cid = h[0x30:0x60].split(b"\0")[0].decode("ascii", "replace")
    hdr = {"release_type": rel, "platform": plat, "meta_offset": meta_off, "meta_count": meta_cnt, "meta_size": meta_size,
           "item_count": items, "total_size": total, "data_offset": data_off, "data_size": data_size, "content_id": cid,
           "title_id": title_id_from_content_id(cid), "qa_digest": h[0x60:0x70], "iv": h[0x70:0x80],
           "file_size": os.path.getsize(path)}
    if plat != PLATFORM_PS3:
        raise PkgError(f"this PKG is for PSP/PS Vita (platform {plat}), not a PS3 package")
    if rel not in (RELEASE_RETAIL, RELEASE_DEBUG):
        raise PkgError(f"unknown PKG release type 0x{rel:04X}")
    if data_off + data_size > hdr["file_size"]:
        raise PkgError(f"truncated PKG: data area ends at {data_off + data_size:,} but the file is "
                       f"{hdr['file_size']:,} bytes (incomplete download, or a split package)")
    if items == 0 or items > 1_000_000:
        raise PkgError(f"implausible PKG item count {items}")
    return hdr


def _safe_rel(name):
    name = name.replace("\\", "/").strip("/")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." or ":" in p for p in parts):
        raise PkgError(f"unsafe path in the PKG file table: {name!r}")
    return parts


def read_pkg_entries(path, hdr=None, ks=None):
    hdr = hdr or read_pkg_header(path)
    ks = ks or Keystream(hdr["release_type"], hdr["iv"], hdr["qa_digest"])
    n = hdr["item_count"]
    with open(path, "rb") as f:
        f.seek(hdr["data_offset"])
        table = ks.decrypt(0, f.read(n * 32))
        if len(table) != n * 32:
            raise PkgError("truncated PKG file table")
        out = []
        for i in range(n):
            no, ns, fo, fs, flags, _pad = struct.unpack_from(">IIQQII", table, i * 32)
            if ns == 0 or ns > 4096 or no + ns > hdr["data_size"] or fo + fs > hdr["data_size"]:
                raise PkgError(f"bad PKG file table entry {i} (wrong key or corrupt package)")
            f.seek(hdr["data_offset"] + no)
            name = ks.decrypt(no, f.read(ns)).split(b"\0")[0].decode("utf-8", "replace")
            kind = flags & 0xFF
            out.append({"name": name, "offset": fo, "size": fs, "flags": flags, "type": kind,
                        "dir": kind == ENTRY_FOLDER or (kind == 0x12 and fs == 0)})
    return out


def pkg_summary(path):
    hdr = read_pkg_header(path)
    ents = read_pkg_entries(path, hdr)
    names = {e["name"].upper() for e in ents}
    return {"content_id": hdr["content_id"], "title_id": hdr["title_id"], "items": len(ents),
            "data_size": hdr["data_size"], "has_param_sfo": "PARAM.SFO" in names,
            "has_eboot": "USRDIR/EBOOT.BIN" in names, "release": "retail" if hdr["release_type"] == RELEASE_RETAIL else "debug"}


def extract_pkg(path, dest_root, log=None, stop=None, free_margin_gb=0):
    """Extract a PS3 PKG into dest_root/<TITLE_ID>/ (PSN HDD game layout). Re-uses a finished earlier extraction of the
    same package (size + mtime + content id recorded in DONE_MARKER). Returns (game_dir, info). Never deletes."""
    log = log or (lambda m: None)
    path = os.path.abspath(path)
    hdr = read_pkg_header(path)
    st = os.stat(path)
    ident = {"pkg": path, "size": st.st_size, "mtime_ns": st.st_mtime_ns, "content_id": hdr["content_id"]}
    game_dir = os.path.join(os.path.abspath(dest_root), hdr["title_id"] or "PKG_" + hashlib.sha1(path.encode()).hexdigest()[:8])
    marker = game_dir + DONE_MARKER       # beside the game folder (not inside it: the game folder holds game files only)
    if os.path.isfile(marker):
        try:
            with open(marker, encoding="utf-8") as fh:
                old = json.load(fh)
            if all(old.get(k) == v for k, v in ident.items()):
                log(f"   pkg: already extracted earlier -> {game_dir}")
                return game_dir, old
        except Exception:
            pass
    os.makedirs(game_dir, exist_ok=True)
    need = hdr["data_size"] / 2**30 + free_margin_gb
    free = shutil.disk_usage(game_dir).free / 2**30
    if free < need:
        raise PkgError(f"DISK_LOW extracting the PKG needs {need:.1f} GB free on {game_dir} (only {free:.1f} GB)")
    ks = Keystream(hdr["release_type"], hdr["iv"], hdr["qa_digest"])
    if ks.backend != "cryptography" and hdr["release_type"] == RELEASE_RETAIL:
        log("   pkg: the 'cryptography' package is not installed: using the slow pure-Python AES "
            "(pip install cryptography makes this much faster)")
    ents = read_pkg_entries(path, hdr, ks)
    total = sum(e["size"] for e in ents if not e["dir"]) or 1
    log(f"   pkg: {hdr['content_id']} [{hdr['title_id']}] {len(ents)} items, {total / 2**30:.2f} GB, "
        f"{'retail' if hdr['release_type'] == RELEASE_RETAIL else 'debug'} package, AES backend {ks.backend}")
    done, t0, last = 0, time.time(), 0.0
    with open(path, "rb") as f:
        for e in ents:
            parts = _safe_rel(e["name"])
            out = os.path.join(game_dir, *parts)
            if e["dir"]:
                os.makedirs(out, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(out), exist_ok=True)
            tmp = out + ".saud_part"
            pos, left = e["offset"], e["size"]
            f.seek(hdr["data_offset"] + pos)
            with open(tmp, "wb") as o:
                while left:
                    if stop and stop():
                        raise PkgError("stopped by the user")
                    b = f.read(min(CHUNK, left))
                    if not b:
                        raise PkgError(f"truncated PKG while reading {e['name']}")
                    o.write(ks.decrypt(pos, b))
                    pos += len(b); left -= len(b); done += len(b)
                    if time.time() - last > 5:
                        last = time.time()
                        rate = done / max(0.001, last - t0) / 2**20
                        log(f"   pkg: {done * 100 // total}% ({done / 2**30:.2f} of {total / 2**30:.2f} GB, {rate:.0f} MB/s)")
            os.replace(tmp, out)
    info = dict(ident, title_id=hdr["title_id"], items=len(ents), bytes=total, game_dir=game_dir,
                finished=time.strftime("%Y-%m-%dT%H:%M:%S"), aes=ks.backend)
    with open(marker, "w", encoding="utf-8") as m:
        json.dump(info, m, indent=1)
    log(f"   pkg: extracted {len(ents)} items in {time.time() - t0:.0f} s -> {game_dir}")
    return game_dir, info


# ---------------------------------------------------------------------------------------------------------- RAP
def find_rap_files(*folders):
    """.rap files directly inside the given folders or their 'exdata' subfolders (no deep walk), de-duplicated"""
    out, seen = [], set()
    for d in folders:
        if not d or not os.path.isdir(d):
            continue
        for sub in (d, os.path.join(d, "exdata"), os.path.join(d, "EXDATA")):
            try:
                names = sorted(os.listdir(sub))
            except OSError:
                continue
            for n in names:
                p = os.path.join(sub, n)
                key = os.path.normcase(os.path.abspath(p))
                if n.lower().endswith(".rap") and os.path.isfile(p) and os.path.getsize(p) == 16 and key not in seen:
                    seen.add(key); out.append(os.path.abspath(p))
    return out


def rap_content_id(rap_path):
    stem = os.path.splitext(os.path.basename(rap_path))[0]
    return stem if CONTENT_ID_RE.match(stem) else None


def install_raps(raps, exdata_dir, fallback_content_id=None, log=None):
    """copy .rap files into exdata_dir as <CONTENT_ID>.rap. An existing file is never overwritten.
    Returns a list of (rap, target, action) with action in copied / present / skipped."""
    log = log or (lambda m: None)
    done = []
    if not raps:
        return done
    os.makedirs(exdata_dir, exist_ok=True)
    for r in raps:
        cid = rap_content_id(r) or (fallback_content_id if len(raps) == 1 else None)
        if not cid:
            done.append((r, None, "skipped")); log(f"   rap: {r}: name is not a content id, skipped")
            continue
        tgt = os.path.join(exdata_dir, cid + ".rap")
        if os.path.isfile(tgt):
            with open(tgt, "rb") as a, open(r, "rb") as b:
                act = "present" if a.read() == b.read() else "present-different (kept)"
        else:
            shutil.copyfile(r, tgt); act = "copied"
        done.append((r, tgt, act)); log(f"   rap: {os.path.basename(r)} -> {tgt} ({act})")
    return done


def rpcs3_exdata_dir(rpcs3_exe, user="00000001"):
    """dev_hdd0/home/<user>/exdata of an RPCS3 folder install (reads config/vfs.yml or vfs.yml when present)"""
    root = os.path.dirname(os.path.abspath(rpcs3_exe))
    hdd0 = os.path.join(root, "dev_hdd0")
    for cfg in (os.path.join(root, "config", "vfs.yml"), os.path.join(root, "vfs.yml")):
        try:
            with open(cfg, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        found = None
        for line in lines:
            m = re.match(r"\s*/dev_hdd0/\s*:\s*(.+?)\s*$", line)
            if m and m.group(1).strip("'\""):
                found = os.path.normpath(m.group(1).strip("'\"").replace("$(EmulatorDir)", root + "/"))
                break
        if found:
            hdd0 = found
            break
    return os.path.join(hdd0, "home", user, "exdata")
