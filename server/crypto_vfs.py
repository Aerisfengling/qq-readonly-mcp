"""Read-only QQNT SQLCipher key extraction and zero-copy apsw VFS."""

from __future__ import annotations

import collections
import ctypes
import hashlib
import hmac as hmac_mod
import json
import os
import struct
import subprocess
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES

HEADER_OFFSET = 1024
PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
RESERVE_SZ = 48  # IV(16) + HMAC-SHA1(20) + padding(12)
SQLITE_HDR = b"SQLite format 3\x00"
WAL_HEADER_SZ = 32
WAL_FRAME_HEADER_SZ = 24
DEFAULT_VFS_NAME = "qq_readonly_vfs"

if os.name == "nt":
    import ctypes.wintypes as wt

    _kernel32 = ctypes.windll.kernel32

    class _MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD),
            ("_pad1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
            ("_pad2", wt.DWORD),
        ]
else:
    _kernel32 = None
    _MBI = None


def default_state_dir() -> Path:
    return Path.home() / ".qq-readonly-mcp"


def discover_qqnt_db_dir(explicit: str = "") -> Path | None:
    """Locate active `<uin>/nt_qq/nt_db` directory on Windows."""
    cand_arg = (explicit or os.environ.get("QQNT_DB_DIR", "")).strip()
    if cand_arg:
        p = Path(cand_arg).expanduser()
        if (p / "nt_msg.db").is_file():
            return p
        if (p / "nt_qq" / "nt_db" / "nt_msg.db").is_file():
            return p / "nt_qq" / "nt_db"

    roots: list[Path] = []
    ini = Path(r"C:\Users\Public\Documents\Tencent\QQ\UserDataInfo.ini")
    if ini.is_file():
        try:
            txt = ini.read_bytes().decode("gbk", errors="replace")
            for line in txt.splitlines():
                if line.startswith("UserDataSavePath="):
                    sp = line.split("=", 1)[1].strip()
                    if sp:
                        roots.append(Path(sp))
        except OSError:
            pass

    roots.append(Path.home() / "Documents" / "Tencent Files")
    best: tuple[int, Path] | None = None
    for root in roots:
        if not root.is_dir():
            continue
        try:
            children = list(root.iterdir())
        except OSError:
            continue
        for ch in children:
            if not ch.is_dir():
                continue
            nt_db = ch / "nt_qq" / "nt_db"
            msg_db = nt_db / "nt_msg.db"
            if msg_db.is_file():
                try:
                    sz = msg_db.stat().st_size
                except OSError:
                    sz = 0
                if best is None or sz > best[0]:
                    best = (sz, nt_db)
    return best[1] if best else None


def read_qqnt_page1(db_path: Path) -> bytes:
    with open(db_path, "rb") as f:
        f.seek(HEADER_OFFSET)
        return f.read(PAGE_SZ)


def verify_qqnt_enc_key(enc_key: bytes, page1: bytes) -> bool:
    """Verify 32-byte raw AES key against QQNT page 1 HMAC-SHA1 and AES-256-CBC header."""
    if len(enc_key) != KEY_SZ or len(page1) < PAGE_SZ:
        return False
    salt = page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    for kdf_alg in ("sha512", "sha1"):
        try:
            mac_key = hashlib.pbkdf2_hmac(kdf_alg, enc_key, mac_salt, 2, dklen=KEY_SZ)
            hmac_data = page1[SALT_SZ : PAGE_SZ - RESERVE_SZ + 16]
            stored = page1[PAGE_SZ - RESERVE_SZ + 16 : PAGE_SZ - RESERVE_SZ + 16 + 20]
            hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha1)
            hm.update(struct.pack("<I", 1))
            if hm.digest() == stored:
                iv = page1[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + 16]
                dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(page1[SALT_SZ : PAGE_SZ - RESERVE_SZ])
                if dec[0:2] == b"\x10\x00" and dec[4] in (RESERVE_SZ, 80):
                    return True
        except Exception:
            continue
    return False


def _get_qq_pids() -> list[tuple[int, int]]:
    if os.name != "nt":
        return []
    r = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq QQ.exe", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    pids: list[tuple[int, int]] = []
    for line in r.stdout.strip().splitlines():
        if not line.strip():
            continue
        parts = line.strip('"').split('","')
        if len(parts) >= 5 and parts[1].isdigit():
            pid = int(parts[1])
            mem = int(parts[4].replace(",", "").replace(" K", "").strip() or "0")
            pids.append((pid, mem))
    pids.sort(key=lambda x: x[1], reverse=True)
    return pids


def _read_proc_mem(h: int, addr: int, sz: int) -> bytes | None:
    if not _kernel32 or addr < 0x10000 or addr >= 0x7FFFFFFFFFFF:
        return None
    buf = ctypes.create_string_buffer(sz)
    n = ctypes.c_size_t(0)
    if _kernel32.ReadProcessMemory(h, ctypes.c_uint64(addr), buf, sz, ctypes.byref(n)):
        return buf.raw[: n.value]
    return None


def _enum_proc_regions(h: int) -> list[tuple[int, int]]:
    if not _kernel32 or _MBI is None:
        return []
    regs: list[tuple[int, int]] = []
    addr = 0
    mbi = _MBI()
    readable = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
    while addr < 0x7FFFFFFFFFFF:
        if _kernel32.VirtualQueryEx(h, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and mbi.Protect in readable and 0 < mbi.RegionSize < 256 * 1024 * 1024:
            regs.append((mbi.BaseAddress, mbi.RegionSize))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regs


def _probe_codec_ctx_for_key(h: int, ctx_ptr: int, page1: bytes) -> bytes | None:
    ctx = _read_proc_mem(h, ctx_ptr - 128, 384)
    if not ctx:
        ctx = _read_proc_mem(h, ctx_ptr, 128)
        base_off = 0
    else:
        base_off = 128
    if not ctx:
        return None
    fast_first = [base_off + 32] if base_off + 32 + 8 <= len(ctx) else []
    fast_offsets = fast_first + [off for off in range(0, len(ctx) - 8, 8) if off not in fast_first]
    for off1 in fast_offsets:
        p1_addr = struct.unpack_from("<Q", ctx, off1)[0]
        if not (0x10000 <= p1_addr < 0x7FFFFFFFFFFF):
            continue
        b1 = _read_proc_mem(h, p1_addr, 128)
        if not b1:
            continue
        inner_offsets = [8] + [off for off in range(0, len(b1) - 8, 8) if off != 8]
        for off2 in inner_offsets:
            p2_addr = struct.unpack_from("<Q", b1, off2)[0]
            if not (0x10000 <= p2_addr < 0x7FFFFFFFFFFF):
                continue
            b2 = _read_proc_mem(h, p2_addr, KEY_SZ)
            if b2 and len(b2) == KEY_SZ and len(set(b2)) >= 12 and verify_qqnt_enc_key(b2, page1):
                return b2
        if len(b1) >= KEY_SZ and len(set(b1[:KEY_SZ])) >= 12 and verify_qqnt_enc_key(b1[:KEY_SZ], page1):
            return b1[:KEY_SZ]
    return None


def extract_qqnt_keys(
    db_dir: Path,
    keys_path: Path | None = None,
    *,
    force_refresh: bool = False,
    target_dbs: tuple[str, ...] = ("nt_msg.db", "profile_info.db", "group_info.db"),
) -> dict[str, dict[str, str]]:
    """Verify cached raw AES keys or extract them read-only from running QQ.exe SQLCipher codec_ctx."""
    kpath = keys_path or (default_state_dir() / "all_keys.json")
    legacy_path = Path.home() / ".qqnt-readonly" / "all_keys.json"
    if not kpath.is_file() and legacy_path.is_file():
        try:
            kpath.parent.mkdir(parents=True, exist_ok=True)
            kpath.write_bytes(legacy_path.read_bytes())
        except OSError:
            pass

    targets: dict[str, tuple[str, bytes]] = {}
    for name in target_dbs:
        p = db_dir / name
        if p.is_file() and p.stat().st_size >= HEADER_OFFSET + PAGE_SZ:
            p1 = read_qqnt_page1(p)
            targets[name] = (p1[:SALT_SZ].hex(), p1)
    if not targets:
        raise RuntimeError(f"No QQNT SQLCipher databases found in {db_dir}")

    existing: dict[str, Any] = {}
    if kpath.is_file():
        try:
            loaded = json.loads(kpath.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except Exception:
            existing = {}

    verified: dict[str, dict[str, str]] = {}
    remaining: dict[str, tuple[str, bytes]] = {}
    for name, (salt_hex, p1) in targets.items():
        if not force_refresh:
            ent = existing.get(name)
            if isinstance(ent, dict) and ent.get("enc_key"):
                try:
                    ek = bytes.fromhex(str(ent["enc_key"]))
                    if verify_qqnt_enc_key(ek, p1):
                        verified[name] = {"enc_key": ek.hex(), "salt": salt_hex}
                        continue
                except Exception:
                    pass
        remaining[name] = (salt_hex, p1)

    if not remaining:
        return verified

    if os.name != "nt" or not _kernel32:
        raise RuntimeError("QQNT key extraction requires Windows with running QQ.exe")

    pids = _get_qq_pids()
    if not pids:
        raise RuntimeError("QQ.exe is not running; open QQ first to refresh keys")

    for pid, _mem in pids:
        if not remaining:
            break
        h = _kernel32.OpenProcess(0x0410, False, pid)
        if not h:
            continue
        try:
            regs = _enum_proc_regions(h)
            regions_data: list[tuple[int, bytes]] = []
            salt_addrs: dict[str, list[int]] = {}
            for base, sz in regs:
                data = _read_proc_mem(h, base, sz)
                if not data:
                    continue
                regions_data.append((base, data))
                for name, (salt_hex, _) in remaining.items():
                    sb = bytes.fromhex(salt_hex)
                    pos = data.find(sb)
                    while pos >= 0:
                        salt_addrs.setdefault(name, []).append(base + pos)
                        pos = data.find(sb, pos + 1)

            for name, addrs in salt_addrs.items():
                if name not in remaining:
                    continue
                salt_hex, p1 = remaining[name]
                for saddr in addrs:
                    pat = struct.pack("<Q", saddr)
                    for base, data in regions_data:
                        pos = data.find(pat)
                        while pos >= 0:
                            kbytes = _probe_codec_ctx_for_key(h, base + pos, p1)
                            if kbytes:
                                verified[name] = {"enc_key": kbytes.hex(), "salt": salt_hex}
                                remaining.pop(name, None)
                                break
                            pos = data.find(pat, pos + 8)
                        if name not in remaining:
                            break
                    if name not in remaining:
                        break
        finally:
            _kernel32.CloseHandle(h)

    if verified:
        merged = dict(existing)
        merged.update(verified)
        kpath.parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(str(kpath) + f".tmp.{os.getpid()}")
        tmp.write_text(json.dumps(merged, indent=2), encoding="utf-8")
        os.replace(tmp, kpath)

    if remaining:
        raise RuntimeError(f"Could not verify keys for QQNT DBs: {sorted(remaining.keys())}")
    return verified


def _build_wal_index(wal_path: Path) -> tuple[int, dict[int, int]]:
    """Scan live `*-wal` header & frames read-only -> {pgno: file_offset_of_page_bytes}."""
    if not wal_path.is_file():
        return (0, {})
    try:
        wal_sz = wal_path.stat().st_size
    except OSError:
        return (0, {})
    if wal_sz < WAL_HEADER_SZ + WAL_FRAME_HEADER_SZ + PAGE_SZ:
        return (0, {})

    frame_map: dict[int, int] = {}
    commit_map: dict[int, int] = {}
    with open(wal_path, "rb") as wf:
        hdr = wf.read(WAL_HEADER_SZ)
        if len(hdr) < WAL_HEADER_SZ:
            return (0, {})
        magic, _fmt, pgsz, _ckpt, s1, s2 = struct.unpack(">IIIIII", hdr[:24])
        if magic not in (0x377F0682, 0x377F0683) or pgsz != PAGE_SZ:
            return (0, {})
        pos = WAL_HEADER_SZ
        frame_sz = WAL_FRAME_HEADER_SZ + PAGE_SZ
        while pos + frame_sz <= wal_sz:
            fh = wf.read(WAL_FRAME_HEADER_SZ)
            if len(fh) < WAL_FRAME_HEADER_SZ:
                break
            pgno, db_pages, fs1, fs2 = struct.unpack(">IIII", fh[:16])
            wf.seek(PAGE_SZ, os.SEEK_CUR)
            page_off = pos + WAL_FRAME_HEADER_SZ
            pos += frame_sz
            if pgno <= 0 or fs1 != s1 or fs2 != s2:
                break
            commit_map[pgno] = page_off
            if db_pages > 0:
                frame_map.update(commit_map)
                commit_map.clear()
        if not frame_map and commit_map:
            frame_map.update(commit_map)
    return (len(frame_map), frame_map)


def decrypt_qqnt_page(enc_key: bytes, cipher_page: bytes, pgno: int) -> bytes:
    iv = cipher_page[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + 16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    zero_res = b"\x00" * RESERVE_SZ
    if pgno == 1:
        dec = bytearray(SQLITE_HDR + cipher.decrypt(cipher_page[SALT_SZ : PAGE_SZ - RESERVE_SZ]) + zero_res)
        dec[18] = 1
        dec[19] = 1
        return bytes(dec)
    return cipher.decrypt(cipher_page[: PAGE_SZ - RESERVE_SZ]) + zero_res


def register_qqnt_vfs(key_by_norm_path: dict[str, bytes], vfs_name: str = DEFAULT_VFS_NAME) -> Any:
    """Register zero-copy apsw VFS decrypting QQNT 1024-offset SQLCipher pages & live WAL in-place."""
    import apsw

    class QQNTReadonlyVFSFile(apsw.VFSFile):
        def __init__(self, vfs_inst: Any, raw_name: Any, flags: Any) -> None:
            fn = raw_name.filename() if hasattr(raw_name, "filename") else str(raw_name)
            norm = os.path.normcase(os.path.abspath(fn))
            self._norm = norm
            self._enc_key = key_by_norm_path.get(norm)
            self._is_encrypted = self._enc_key is not None
            self._page_cache: collections.OrderedDict[int, bytes] = collections.OrderedDict()
            self._max_cached = 4096
            self._wal_map: dict[int, int] = {}
            self._wal_pages: dict[int, bytes] = {}
            self._wal_fp = None
            if self._is_encrypted:
                self._db_fp = open(fn, "rb")
                self._raw_size = max(0, os.path.getsize(fn) - HEADER_OFFSET)
                wal_path = Path(fn + "-wal")
                _cnt, self._wal_map = _build_wal_index(wal_path)
                if self._wal_map:
                    max_wal_pg = max(self._wal_map)
                    if max_wal_pg * PAGE_SZ > self._raw_size:
                        self._raw_size = max_wal_pg * PAGE_SZ
                    if len(self._wal_map) <= 16384:
                        try:
                            with open(wal_path, "rb") as wfp:
                                for pgno, wal_off in self._wal_map.items():
                                    wfp.seek(wal_off)
                                    raw_pg = wfp.read(PAGE_SZ)
                                    if len(raw_pg) == PAGE_SZ:
                                        self._wal_pages[pgno] = raw_pg
                        except OSError:
                            self._wal_pages.clear()
                    else:
                        self._wal_fp = open(wal_path, "rb")
            else:
                self._db_fp = None
                self._raw_size = 0
                super().__init__("", raw_name, flags)

        def xFileSize(self) -> int:
            if self._is_encrypted:
                return self._raw_size
            return super().xFileSize()

        def _get_plain_page(self, pgno: int) -> bytes:
            cached = self._page_cache.get(pgno)
            if cached is not None:
                self._page_cache.move_to_end(pgno)
                return cached
            raw_page = self._wal_pages.get(pgno, b"")
            if len(raw_page) < PAGE_SZ and pgno in self._wal_map and self._wal_fp is not None:
                self._wal_fp.seek(self._wal_map[pgno])
                raw_page = self._wal_fp.read(PAGE_SZ)
            if len(raw_page) < PAGE_SZ and self._db_fp is not None:
                off = HEADER_OFFSET + (pgno - 1) * PAGE_SZ
                self._db_fp.seek(off)
                raw_page = self._db_fp.read(PAGE_SZ)
            if len(raw_page) < PAGE_SZ:
                return b"\x00" * PAGE_SZ
            plain = decrypt_qqnt_page(self._enc_key, raw_page, pgno)
            self._page_cache[pgno] = plain
            if len(self._page_cache) > self._max_cached:
                self._page_cache.popitem(last=False)
            return plain

        def xRead(self, amount: int, offset: int) -> bytes:
            if not self._is_encrypted:
                return super().xRead(amount, offset)
            if offset >= self._raw_size:
                return b""
            end = min(offset + amount, self._raw_size)
            out = bytearray()
            pos = offset
            while pos < end:
                pgno = (pos // PAGE_SZ) + 1
                pg_off = pos % PAGE_SZ
                take = min(PAGE_SZ - pg_off, end - pos)
                plain = self._get_plain_page(pgno)
                out.extend(plain[pg_off : pg_off + take])
                pos += take
            return bytes(out)

        def xFileControl(self, op: int, ptr: Any) -> bool:
            if self._is_encrypted:
                return False
            return super().xFileControl(op, ptr)

        def xDeviceCharacteristics(self) -> int:
            if self._is_encrypted:
                return apsw.SQLITE_IOCAP_IMMUTABLE
            return super().xDeviceCharacteristics()

        def xLock(self, level: int) -> None:
            if not self._is_encrypted:
                super().xLock(level)

        def xUnlock(self, level: int) -> None:
            if not self._is_encrypted:
                super().xUnlock(level)

        def xCheckReservedLock(self) -> bool:
            if self._is_encrypted:
                return False
            return super().xCheckReservedLock()

        def xClose(self) -> None:
            if self._is_encrypted:
                if self._db_fp is not None:
                    self._db_fp.close()
                    self._db_fp = None
                if self._wal_fp is not None:
                    self._wal_fp.close()
                    self._wal_fp = None
                self._wal_pages.clear()
                self._page_cache.clear()
            else:
                super().xClose()

    class QQNTReadonlyVFS(apsw.VFS):
        def __init__(self) -> None:
            super().__init__(vfs_name, "")

        def xOpen(self, name: Any, flags: Any) -> Any:
            return QQNTReadonlyVFSFile(self, name, flags)

    return QQNTReadonlyVFS()
