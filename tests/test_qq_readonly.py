"""Synthetic unit tests for qq-readonly-mcp (zero personal data or live QQ dependency)."""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import os
import sqlite3
import struct
import sys
from pathlib import Path

from Crypto.Cipher import AES

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "server"))

from crypto_vfs import (  # noqa: E402
    HEADER_OFFSET,
    PAGE_SZ,
    RESERVE_SZ,
    SALT_SZ,
    WAL_FRAME_HEADER_SZ,
    WAL_HEADER_SZ,
    verify_qqnt_enc_key,
)
from mcp_server import QQMCPServer  # noqa: E402
from proto_40800 import decode_40800  # noqa: E402
from qq_store import QQReadonlyStore  # noqa: E402


def _encode_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_varint(field: int, val: int) -> bytes:
    return _encode_varint((field << 3) | 0) + _encode_varint(val)


def _pb_bytes(field: int, val: bytes) -> bytes:
    return _encode_varint((field << 3) | 2) + _encode_varint(len(val)) + val


def _make_40800_text_mention_reply(text: str, *, at_uin: int = 0, at_uid: str = "", reply_uid: str = "", reply_name: str = "") -> bytes:
    segs: list[bytes] = []
    if reply_uid or reply_name:
        rseg = _pb_varint(45002, 7)
        if reply_uid:
            rseg += _pb_bytes(40020, reply_uid.encode("utf-8"))
        if reply_name:
            rseg += _pb_bytes(47421, reply_name.encode("utf-8"))
        segs.append(_pb_bytes(40800, rseg))
    if at_uin or at_uid:
        mseg = (
            _pb_varint(45002, 1)
            + _pb_varint(45102, 2)
            + _pb_bytes(45101, f"@{at_uid or at_uin}".encode("utf-8"))
        )
        if at_uin:
            mseg += _pb_varint(45103, at_uin)
        if at_uid:
            mseg += _pb_bytes(45105, at_uid.encode("utf-8"))
        segs.append(_pb_bytes(40800, mseg))
    tseg = _pb_varint(45002, 1) + _pb_varint(45102, 0) + _pb_bytes(45101, text.encode("utf-8"))
    segs.append(_pb_bytes(40800, tseg))
    return b"".join(segs)


def _encrypt_qqnt_page(enc_key: bytes, salt: bytes, plain_page: bytes, pgno: int) -> bytes:
    iv = hashlib.sha256(f"iv:{pgno}".encode("ascii")).digest()[:16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    if pgno == 1:
        body = cipher.encrypt(plain_page[16 : PAGE_SZ - RESERVE_SZ])
        head_and_body = salt + body
    else:
        body = cipher.encrypt(plain_page[: PAGE_SZ - RESERVE_SZ])
        head_and_body = body

    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=32)
    hmac_data = (head_and_body[16:] if pgno == 1 else head_and_body) + iv
    hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha1)
    hm.update(struct.pack("<I", pgno))
    reserve = iv + hm.digest() + (b"\x00" * 12)
    return head_and_body + reserve


def _encrypt_sqlite_to_qqnt(plain_db: Path, out_db: Path, enc_key: bytes, salt: bytes) -> None:
    raw = plain_db.read_bytes()
    assert len(raw) % PAGE_SZ == 0
    num_pages = len(raw) // PAGE_SZ
    header_1024 = b"SQLite header 3\x00" + b"QQ_NT DB" + (b"\x00" * (HEADER_OFFSET - 24))
    out = bytearray(header_1024)
    for idx in range(num_pages):
        pg = raw[idx * PAGE_SZ : (idx + 1) * PAGE_SZ]
        if idx == 0:
            pg = bytearray(pg)
            pg[20] = RESERVE_SZ
            pg = bytes(pg)
        out.extend(_encrypt_qqnt_page(enc_key, salt, pg, idx + 1))
    out_db.write_bytes(bytes(out))


def _open_reserved_sqlite(db_path: Path) -> sqlite3.Connection:
    """Create a standard SQLite DB with 48 reserved bytes per page so page-tail encryption never truncates cells."""
    c0 = sqlite3.connect(db_path)
    c0.execute(f"PRAGMA page_size = {PAGE_SZ}")
    c0.execute("CREATE TABLE _tmp_res(x INTEGER)")
    c0.execute("DROP TABLE _tmp_res")
    c0.commit()
    c0.close()
    raw = bytearray(db_path.read_bytes())
    raw[20] = RESERVE_SZ
    struct.pack_into(">H", raw, 105, PAGE_SZ - RESERVE_SZ)
    db_path.write_bytes(bytes(raw))
    return sqlite3.connect(db_path)


def _create_synthetic_qqnt_env(tmp_path: Path) -> tuple[Path, Path]:
    nt_db = tmp_path / "1000001" / "nt_qq" / "nt_db"
    nt_db.mkdir(parents=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)

    enc_key = bytes(range(1, 33))
    salt = bytes(range(100, 116))
    keys_meta: dict[str, dict[str, str]] = {}

    # 1. profile_info.db
    p_plain = tmp_path / "p_plain.db"
    pc = _open_reserved_sqlite(p_plain)
    pc.execute('CREATE TABLE profile_info_v6("1000" TEXT PRIMARY KEY, "1002" TEXT, "20002" BLOB, "20009" BLOB)')
    pc.execute('INSERT INTO profile_info_v6 VALUES (?, ?, ?, ?)', ("u_self_synth_1", "1000001", b"SelfUser", b""))
    pc.execute('INSERT INTO profile_info_v6 VALUES (?, ?, ?, ?)', ("u_peer_synth_2", "2000002", b"AliceNick", b"AliceRemark"))
    pc.commit()
    pc.close()
    _encrypt_sqlite_to_qqnt(p_plain, nt_db / "profile_info.db", enc_key, salt)
    keys_meta["profile_info.db"] = {"enc_key": enc_key.hex(), "salt": salt.hex()}

    # 2. group_info.db
    g_plain = tmp_path / "g_plain.db"
    gc = _open_reserved_sqlite(g_plain)
    gc.execute('CREATE TABLE group_list("60001" TEXT PRIMARY KEY, "60007" BLOB)')
    gc.execute('INSERT INTO group_list VALUES (?, ?)', ("9000001", b"TestDevGroup"))
    gc.execute('CREATE TABLE group_member3_fts("60001" TEXT, "1002" TEXT, "1000" TEXT, "20002" BLOB, "64003" BLOB)')
    gc.execute('INSERT INTO group_member3_fts VALUES (?, ?, ?, ?, ?)', ("9000001", "2000002", "u_peer_synth_2", b"AliceNick", b"AliceGroupCard"))
    gc.commit()
    gc.close()
    _encrypt_sqlite_to_qqnt(g_plain, nt_db / "group_info.db", enc_key, salt)
    keys_meta["group_info.db"] = {"enc_key": enc_key.hex(), "salt": salt.hex()}

    # 3. nt_msg.db + WAL frame test
    m_plain = tmp_path / "m_plain.db"
    mc = _open_reserved_sqlite(m_plain)
    col_defs = (
        '"40001" INTEGER PRIMARY KEY, "40011" INTEGER, "40013" INTEGER, '
        '"40020" TEXT, "40021" TEXT, "40027" TEXT, "40030" TEXT, "40033" TEXT, '
        '"40050" INTEGER, "40003" INTEGER, "40090" BLOB, "40093" BLOB, "40800" BLOB'
    )
    mc.execute(f"CREATE TABLE c2c_msg_table({col_defs})")
    mc.execute(f"CREATE TABLE group_msg_table({col_defs})")
    mc.execute('CREATE INDEX group_msg_table_idx40027_40003 ON group_msg_table("40027", "40003")')
    mc.execute('CREATE TABLE recent_contact_v3_table("40010" INTEGER, "40021" TEXT, "40027" TEXT, "40030" TEXT, "40050" INTEGER)')
    mc.execute('INSERT INTO recent_contact_v3_table VALUES (1, "u_peer_synth_2", "1", "2000002", 1797000100)')
    mc.execute('INSERT INTO recent_contact_v3_table VALUES (2, "9000001", "1", "", 1797000200)')

    b_dm = _make_40800_text_mention_reply("hello private dm")
    mc.execute(
        "INSERT INTO c2c_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (101, 2, 0, "u_peer_synth_2", "u_peer_synth_2", "9", "2000002", "2000002", 1797000100, 101, b"AliceRemark", b"", b_dm),
    )
    b_grp = _make_40800_text_mention_reply(
        "build passes",
        at_uin=1000001,
        at_uid="u_self_synth_1",
        reply_uid="u_self_synth_1",
        reply_name="SelfUser",
    )
    mc.execute(
        "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (201, 2, 0, "u_peer_synth_2", "9000001", "9000001", "", "2000002", 1797000200, 1, b"AliceNick", b"AliceGroupCard", b_grp),
    )
    mc.commit()
    mc.close()
    _encrypt_sqlite_to_qqnt(m_plain, nt_db / "nt_msg.db", enc_key, salt)
    keys_meta["nt_msg.db"] = {"enc_key": enc_key.hex(), "salt": salt.hex()}

    # Verify page1 verification works cleanly on synthetic DB
    with open(nt_db / "nt_msg.db", "rb") as f:
        f.seek(HEADER_OFFSET)
        p1 = f.read(PAGE_SZ)
    assert verify_qqnt_enc_key(enc_key, p1)

    (state_dir / "all_keys.json").write_text(json.dumps(keys_meta), encoding="utf-8")
    return nt_db, state_dir


def test_decode_40800_and_synthetic_vfs_store_exporter_mcp(tmp_path: Path) -> None:
    nt_db, state_dir = _create_synthetic_qqnt_env(tmp_path)

    # 1. Store queries (status, sessions, resolve, messages, context, search, group members, dump)
    store = QQReadonlyStore(data_dir=state_dir, db_dir=str(nt_db))
    st = store.status()
    assert st["ok"] is True
    assert st["read_only"] is True
    assert st["c2c_sessions"] == 1
    assert st["group_sessions"] == 1

    sessions = store.list_sessions(limit=10)
    assert sessions["count"] == 2

    resolved = store.resolve_chat("Alice")
    assert len(resolved) >= 1 and resolved[0]["chat_id"] == "2000002"

    grp_msgs = store.get_messages("TestDevGroup", limit=10)
    assert grp_msgs["is_group"] is True
    assert grp_msgs["returned"] == 1
    msg = grp_msgs["messages"][0]
    assert msg["sender_name"] == "AliceGroupCard"
    assert msg["mentions"][0]["uin"] == "1000001"
    assert msg["reply_sender_uin"] == "1000001"
    assert "build passes" in msg["text"]

    ctx = store.get_context("TestDevGroup", msg["msg_id"], before=2, after=2)
    assert len(ctx["messages"]) == 1

    members = store.get_group_members("9000001")
    assert members["member_count"] == 1
    assert members["members"][0]["group_card"] == "AliceGroupCard"

    searched = store.search_messages(uin="2000002", limit=10)
    assert searched["ok"] is True and searched["count"] >= 2

    dumped = store.dump_incremental(since_sec=1797000000, max_messages=50)
    assert dumped["ok"] is True and len(dumped["messages"]) == 2

    # 2. Export JSON (qq-chat-exporter schema), JSONL, TXT
    out_json = tmp_path / "export.json"
    exp = store.export_chat("9000001", fmt="json", out_path=str(out_json))
    assert exp["exported_count"] == 1
    parsed_exp = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed_exp["chatInfo"]["type"] == "group"
    assert parsed_exp["chatInfo"]["name"] == "TestDevGroup"
    assert parsed_exp["messages"][0]["sender"]["uin"] == "2000002"
    assert any(el["type"] == "at" for el in parsed_exp["messages"][0]["content"]["elements"])

    out_jsonl = tmp_path / "export.jsonl"
    exp_jsonl = store.export_chat("9000001", fmt="jsonl", out_path=str(out_jsonl))
    assert exp_jsonl["exported_count"] == 1
    jsonl_lines = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(jsonl_lines) == 1
    assert jsonl_lines[0]["sender_uin"] == "2000002"
    assert "build passes" in jsonl_lines[0]["text"]

    out_txt = tmp_path / "export.txt"
    exp_txt = store.export_chat("9000001", fmt="txt", out_path=str(out_txt))
    assert exp_txt["exported_count"] == 1
    txt_body = out_txt.read_text(encoding="utf-8")
    assert "AliceGroupCard" in txt_body
    assert "build passes" in txt_body

    # 3. MCP JSON-RPC 2.0 protocol & readOnlyHint annotations
    mcp = QQMCPServer(data_dir=state_dir, db_dir=str(nt_db))
    init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "qq-readonly"
    tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = tools_resp["result"]["tools"]
    assert len(tools) == 7
    assert all(t["annotations"]["readOnlyHint"] is True for t in tools)
    call_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "qq_get_messages", "arguments": {"chat": "2000002", "limit": 5}},
        }
    )
    body = json.loads(call_resp["result"]["content"][0]["text"])
    assert "UNTRUSTED_QQ_DATA" in body["_notice"]
    assert body["data"]["messages"][0]["text"] == "hello private dm"
