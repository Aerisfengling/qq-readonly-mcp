"""Unified strictly read-only repository & exporter for Windows QQNT 9.9.x local databases."""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from crypto_vfs import (
    DEFAULT_VFS_NAME,
    default_state_dir,
    discover_qqnt_db_dir,
    extract_qqnt_keys,
    register_qqnt_vfs,
)
from proto_40800 import decode_40800

_MSG_COLS = (
    '"40001", "40011", "40013", "40020", "40021", "40027", '
    '"40030", "40033", "40050", CAST("40090" AS BLOB), CAST("40093" AS BLOB), "40800"'
)


def _b2s(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", errors="replace").strip()
    return str(val).strip()


def parse_period_or_range(
    period: str = "",
    start_time: str = "",
    end_time: str = "",
) -> tuple[int | None, int | None]:
    now = datetime.now()
    p = (period or "").strip().lower()
    if p:
        if p in {"today", "今天"}:
            s = now.replace(hour=0, minute=0, second=0, microsecond=0)
            return int(s.timestamp()), int(now.timestamp())
        if p in {"yesterday", "昨天"}:
            y = (now - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            e = y.replace(hour=23, minute=59, second=59)
            return int(y.timestamp()), int(e.timestamp())
        if p in {"this_week", "本周"}:
            s = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
            return int(s.timestamp()), int(now.timestamp())
        if p in {"last_week", "上周"}:
            this_mon = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
            last_mon = this_mon - timedelta(days=7)
            return int(last_mon.timestamp()), int((this_mon - timedelta(seconds=1)).timestamp())
        m = re.fullmatch(r"(\d+)\s*([hdw])", p)
        if m:
            val, unit = int(m.group(1)), m.group(2)
            delta = timedelta(hours=val) if unit == "h" else (timedelta(days=val) if unit == "d" else timedelta(weeks=val))
            return int((now - delta).timestamp()), int(now.timestamp())
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", p):
            dt = datetime.strptime(p, "%Y-%m-%d")
            return int(dt.timestamp()), int(dt.replace(hour=23, minute=59, second=59).timestamp())

    def _parse_one(val: str, is_end: bool) -> int | None:
        v = (val or "").strip()
        if not v:
            return None
        for fmt, date_only in (
            ("%Y-%m-%d %H:%M:%S", False),
            ("%Y-%m-%d %H:%M", False),
            ("%Y-%m-%d", True),
        ):
            try:
                dt = datetime.strptime(v, fmt)
                if date_only and is_end:
                    dt = dt.replace(hour=23, minute=59, second=59)
                return int(dt.timestamp())
            except ValueError:
                continue
        raise ValueError(f"Invalid time format: {v}. Expected YYYY-MM-DD[ HH:MM[:SS]]")

    return _parse_one(start_time, False), _parse_one(end_time, True)


class QQReadonlyStore:
    """Zero-copy read-only access layer for Windows QQNT 9.9.x databases."""

    def __init__(self, data_dir: Path | None = None, db_dir: str = "") -> None:
        self.state_dir = data_dir or default_state_dir()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.keys_path = self.state_dir / "all_keys.json"

        resolved = discover_qqnt_db_dir(db_dir or os.environ.get("QQNT_DB_DIR", ""))
        if not resolved:
            raise RuntimeError("Could not locate QQNT nt_db directory")
        self.db_dir = resolved
        self._vfs_seq = 0

    def _open_dbs(self, *, force_refresh: bool = False) -> tuple[Any, Any, Any, Any, dict[str, dict[str, str]]]:
        import apsw

        keys = extract_qqnt_keys(self.db_dir, self.keys_path, force_refresh=force_refresh)
        kmap: dict[str, bytes] = {}
        for name, info in keys.items():
            kmap[os.path.normcase(os.path.abspath(str(self.db_dir / name)))] = bytes.fromhex(info["enc_key"])

        self._vfs_seq += 1
        vfs_name = f"{DEFAULT_VFS_NAME}_{os.getpid()}_{self._vfs_seq}"
        vfs = register_qqnt_vfs(kmap, vfs_name=vfs_name)
        flags = apsw.SQLITE_OPEN_READONLY | apsw.SQLITE_OPEN_URI
        mconn = apsw.Connection((self.db_dir / "nt_msg.db").resolve().as_uri() + "?immutable=1", flags=flags, vfs=vfs_name)
        pconn = (
            apsw.Connection((self.db_dir / "profile_info.db").resolve().as_uri() + "?immutable=1", flags=flags, vfs=vfs_name)
            if "profile_info.db" in keys
            else None
        )
        gconn = (
            apsw.Connection((self.db_dir / "group_info.db").resolve().as_uri() + "?immutable=1", flags=flags, vfs=vfs_name)
            if "group_info.db" in keys
            else None
        )
        return vfs, mconn, pconn, gconn, keys

    @staticmethod
    def _close_dbs(vfs: Any, *conns: Any) -> None:
        for c in conns:
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass
        try:
            vfs.unregister()
        except Exception:
            pass

    @staticmethod
    def _load_profile_maps(pconn: Any) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
        by_uid: dict[str, dict[str, str]] = {}
        by_uin: dict[str, dict[str, str]] = {}
        if pconn is None:
            return by_uid, by_uin
        try:
            rows = pconn.execute(
                'SELECT "1000", "1002", CAST("20002" AS BLOB), CAST("20009" AS BLOB) FROM profile_info_v6'
            ).fetchall()
        except Exception:
            return by_uid, by_uin
        for raw_uid, raw_uin, raw_nick, raw_remark in rows:
            uid = _b2s(raw_uid)
            uin = _b2s(raw_uin)
            nick = _b2s(raw_nick)
            remark = _b2s(raw_remark)
            rec = {"uid": uid, "uin": uin, "nick": nick, "remark": remark, "name": remark or nick or uin or uid}
            if uid:
                by_uid[uid] = rec
            if uin:
                by_uin[uin] = rec
        return by_uid, by_uin

    @staticmethod
    def _load_group_map(gconn: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        if gconn is None:
            return out
        try:
            for raw_code, raw_name in gconn.execute('SELECT "60001", CAST("60007" AS BLOB) FROM group_list').fetchall():
                code = _b2s(raw_code)
                name = _b2s(raw_name)
                if code:
                    out[code] = name or code
        except Exception:
            pass
        return out

    @staticmethod
    def _load_group_cards(gconn: Any, group_code: str = "", uin: str = "") -> dict[str, str]:
        out: dict[str, str] = {}
        if gconn is None:
            return out
        try:
            if group_code and not uin:
                rows = gconn.execute(
                    'SELECT "1002", "1000", CAST("64003" AS BLOB), CAST("20002" AS BLOB) '
                    'FROM group_member3_fts WHERE "60001"=? OR "60001"=?',
                    (int(group_code) if group_code.isdigit() else group_code, str(group_code)),
                ).fetchall()
                for muin, muid, card, nick in rows:
                    label = _b2s(card) or _b2s(nick)
                    suin = _b2s(muin)
                    suid = _b2s(muid)
                    if suin and label:
                        out[suin] = label
                    if suid and label:
                        out[suid] = label
            elif uin:
                rows = gconn.execute(
                    'SELECT "60001", CAST("64003" AS BLOB), CAST("20002" AS BLOB) '
                    'FROM group_member3_fts WHERE "1002"=? OR "1002"=?',
                    (int(uin) if uin.isdigit() else uin, str(uin)),
                ).fetchall()
                for gcode, card, nick in rows:
                    gc = _b2s(gcode)
                    if gc:
                        out[gc] = _b2s(card) or _b2s(nick)
        except Exception:
            pass
        return out

    def _infer_self_identity(self, by_uin: dict[str, dict[str, str]]) -> tuple[str, str, str]:
        self_uin = ""
        if self.db_dir.parent.name == "nt_qq" and self.db_dir.parent.parent.name.isdigit():
            self_uin = self.db_dir.parent.parent.name
        rec = by_uin.get(self_uin) if self_uin else None
        self_uid = rec["uid"] if rec else ""
        self_name = (rec["name"] if rec else "") or "我"
        return self_uin, self_uid, self_name

    @staticmethod
    def _resolve_person(
        uid: str,
        uin: str,
        fallback_blob_name: Any,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
    ) -> tuple[str, str, str]:
        rec = (by_uin.get(uin) if uin else None) or (by_uid.get(uid) if uid else None)
        eff_uin = uin or (rec["uin"] if rec else "")
        eff_uid = uid or (rec["uid"] if rec else "")
        name = (rec["name"] if rec else "") or _b2s(fallback_blob_name) or eff_uin
        return eff_uin, eff_uid, name

    def _row_to_message(
        self,
        row: tuple[Any, ...],
        *,
        chat_type: str,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        group_map: dict[str, str],
        group_cards: dict[str, str] | None,
        self_uin: str,
        self_uid: str,
        self_name: str,
    ) -> dict[str, Any] | None:
        msg_id, msg_type, direction, suid_raw, puid_raw, cuid_raw, pqq_raw, sqq_raw, ts_sec, n90, n93, blob = row
        if int(msg_type or 0) == 5 or int(direction or 0) == 3:
            return None
        ts_i = int(ts_sec or 0)
        if ts_i <= 0:
            return None

        suid = _b2s(suid_raw)
        suin = _b2s(sqq_raw)
        if suin == "0":
            suin = ""
        s_uin, s_uid, s_name = self._resolve_person(suid, suin, n90 or n93, by_uid, by_uin)
        is_self = (
            int(direction or 0) == 1
            or (bool(self_uin) and s_uin == self_uin)
            or (bool(self_uid) and s_uid == self_uid)
        )

        if chat_type == "group":
            gcode = _b2s(cuid_raw) or _b2s(puid_raw) or _b2s(pqq_raw)
            if not gcode:
                return None
            chat_id = gcode
            chat_name = group_map.get(gcode, gcode)
            peer_uin = ""
            peer_uid = ""
            if group_cards:
                card_name = group_cards.get(s_uin) or group_cards.get(s_uid) or ""
                if card_name:
                    s_name = card_name
        else:
            puid = _b2s(puid_raw)
            puin = _b2s(pqq_raw)
            if puin == "0":
                puin = ""
            peer_uin, peer_uid, chat_name = self._resolve_person(
                puid, puin, None if is_self else (n90 or n93), by_uid, by_uin
            )
            chat_id = peer_uin or peer_uid
            if not chat_id:
                return None

        decoded = decode_40800(blob)
        mentions_out: list[dict[str, str]] = []
        for m in decoded["mentions"]:
            muin, muid, mname = self._resolve_person(m.get("uid", ""), m.get("uin", ""), m.get("name", ""), by_uid, by_uin)
            mentions_out.append({"uin": muin, "uid": muid, "name": m.get("name") or mname})

        reply_raw = decoded.get("reply")
        r_uin = ""
        r_uid = ""
        r_name = ""
        r_summary = ""
        if isinstance(reply_raw, dict):
            r_uin, r_uid, r_name = self._resolve_person(
                reply_raw.get("uid", ""),
                reply_raw.get("uin", ""),
                reply_raw.get("name", ""),
                by_uid,
                by_uin,
            )
            r_summary = str(reply_raw.get("summary") or "")

        return {
            "chat_type": chat_type,
            "chat_id": chat_id,
            "chat_name": chat_name,
            "peer_uin": peer_uin,
            "peer_uid": peer_uid,
            "msg_id": str(msg_id),
            "create_time": ts_i,
            "time": datetime.fromtimestamp(ts_i).strftime("%Y-%m-%d %H:%M:%S"),
            "sender_uin": s_uin,
            "sender_uid": s_uid,
            "sender_name": (self_name if is_self and (not s_name or s_name == self_uin) else s_name),
            "is_self": is_self,
            "text": decoded["text"],
            "mentions": mentions_out,
            "reply_sender_uin": r_uin,
            "reply_sender_uid": r_uid,
            "reply_sender_name": r_name,
            **({"quoted": {"sender": r_name, "text": r_summary}} if (r_name or r_summary) else {}),
            "self_uin": self_uin,
            "self_uid": self_uid,
            "self_name": self_name,
        }

    def _resolve_chat_target(
        self,
        chat: str,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        group_map: dict[str, str],
    ) -> tuple[str, str, str]:
        """Return (chat_type: 'private'|'group', key_for_table, display_name)."""
        c = (chat or "").strip()
        if not c:
            raise ValueError("chat must not be empty")
        if c in group_map:
            return "group", c, group_map[c]
        if c in by_uin:
            rec = by_uin[c]
            return "private", rec["uid"], rec["name"]
        if c in by_uid:
            rec = by_uid[c]
            return "private", c, rec["name"]

        cl = c.lower()
        for gcode, gname in group_map.items():
            if gname.lower() == cl:
                return "group", gcode, gname
        for rec in by_uin.values():
            if cl in (rec["remark"].lower(), rec["nick"].lower(), rec["name"].lower()):
                return "private", rec["uid"], rec["name"]
        for gcode, gname in group_map.items():
            if cl in gname.lower():
                return "group", gcode, gname
        for rec in by_uin.values():
            if cl in rec["remark"].lower() or cl in rec["nick"].lower():
                return "private", rec["uid"], rec["name"]
        raise ValueError(f"Chat not found: {chat}. Call qq_list_sessions or qq_resolve_chat first.")

    # ---- Public Query Methods ----

    def status(self, refresh_keys: bool = False) -> dict[str, Any]:
        vfs, mconn, pconn, gconn, keys = self._open_dbs(force_refresh=refresh_keys)
        try:
            c2c_cnt = mconn.execute('SELECT COUNT(*) FROM recent_contact_v3_table WHERE "40010"=1').fetchone()[0]
            grp_cnt = mconn.execute('SELECT COUNT(*) FROM recent_contact_v3_table WHERE "40010"=2').fetchone()[0]
            wal_active = (self.db_dir / "nt_msg.db-wal").is_file()
            return {
                "ok": bool(keys),
                "read_only": True,
                "zero_copy": True,
                "databases_unlocked": sorted(keys.keys()),
                "c2c_sessions": int(c2c_cnt),
                "group_sessions": int(grp_cnt),
                "wal_active": wal_active,
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def list_sessions(
        self,
        *,
        limit: int = 30,
        query: str = "",
        groups_only: bool = False,
        dms_only: bool = False,
    ) -> dict[str, Any]:
        cap = max(1, min(200, int(limit)))
        ql = (query or "").strip().lower()
        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)

            clause = 'WHERE "40050" > 0'
            if groups_only and not dms_only:
                clause += ' AND "40010" = 2'
            elif dms_only and not groups_only:
                clause += ' AND "40010" = 1'
            else:
                clause += ' AND "40010" IN (1, 2)'

            fetch_n = max(cap * 4, 200) if ql else cap
            rows = mconn.execute(
                f'SELECT "40010", "40021", "40030", "40050" FROM recent_contact_v3_table '
                f'{clause} ORDER BY "40050" DESC LIMIT ?',
                (fetch_n,),
            ).fetchall()

            sessions: list[dict[str, Any]] = []
            for kind, col_21, col_30, ts in rows:
                is_group = int(kind) == 2
                raw_21 = _b2s(col_21)
                raw_30 = _b2s(col_30)
                if raw_30 == "0":
                    raw_30 = ""
                if is_group:
                    cid = raw_21
                    name = group_map.get(cid, cid)
                else:
                    rec = (by_uid.get(raw_21) if raw_21 else None) or (by_uin.get(raw_30) if raw_30 else None)
                    cid = (rec["uin"] if rec else "") or raw_30 or raw_21
                    name = (rec["name"] if rec else "") or cid
                if ql and ql not in name.lower() and ql not in cid.lower():
                    continue
                ts_i = int(ts or 0)
                sessions.append(
                    {
                        "chat_id": cid,
                        "name": name,
                        "is_group": is_group,
                        "last_timestamp": ts_i,
                        "last_time": datetime.fromtimestamp(ts_i).strftime("%Y-%m-%d %H:%M:%S") if ts_i else "",
                    }
                )
                if len(sessions) >= cap:
                    break
            return {"count": len(sessions), "sessions": sessions}
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def resolve_chat(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        q = (query or "").strip()
        if not q:
            return []
        ql = q.lower()
        cap = max(1, min(50, int(limit)))
        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            exact: list[dict[str, Any]] = []
            partial: list[dict[str, Any]] = []

            for gcode, gname in group_map.items():
                item = {"chat_id": gcode, "display_name": gname, "is_group": True}
                if ql in (gcode.lower(), gname.lower()):
                    exact.append(item)
                elif ql in gname.lower() or ql in gcode.lower():
                    partial.append(item)

            for uin, rec in by_uin.items():
                item = {
                    "chat_id": uin,
                    "uid": rec["uid"],
                    "display_name": rec["name"],
                    "nick_name": rec["nick"],
                    "remark": rec["remark"],
                    "is_group": False,
                }
                fields = (uin.lower(), rec["uid"].lower(), rec["remark"].lower(), rec["nick"].lower())
                if any(f == ql for f in fields if f):
                    exact.append(item)
                elif any(ql in f for f in fields if f):
                    partial.append(item)
            return (exact + partial)[:cap]
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def get_messages(
        self,
        chat: str,
        *,
        limit: int = 50,
        offset: int = 0,
        period: str = "",
        start_time: str = "",
        end_time: str = "",
    ) -> dict[str, Any]:
        cap = max(1, min(300, int(limit)))
        off = max(0, int(offset))
        start_ts, end_ts = parse_period_or_range(period, start_time, end_time)

        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)
            ctype, ckey, cname = self._resolve_chat_target(chat, by_uid, by_uin, group_map)
            gcards = self._load_group_cards(gconn, group_code=ckey) if ctype == "group" else None

            collected: list[dict[str, Any]] = []
            if ctype == "group":
                need = cap + off + 50
                rows = mconn.execute(
                    f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                    (ckey, need),
                ).fetchall()
            else:
                # Bounded tail scan of c2c_msg_table matched by peer_uid or peer_uin
                scan_n = max(4000, (cap + off) * 15)
                raw_rows = mconn.execute(
                    f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT ?',
                    (scan_n,),
                ).fetchall()
                target_rec = by_uid.get(ckey)
                t_uin = target_rec["uin"] if target_rec else ""
                rows = [
                    r
                    for r in raw_rows
                    if _b2s(r[4]) == ckey or (t_uin and _b2s(r[6]) == t_uin)
                ]

            for r in rows:
                ts_val = int(r[8] or 0)
                if start_ts is not None and ts_val < start_ts:
                    continue
                if end_ts is not None and ts_val > end_ts:
                    continue
                item = self._row_to_message(
                    r,
                    chat_type=ctype,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    group_cards=gcards,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                if item:
                    collected.append(item)

            collected.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]), reverse=True)
            has_more = len(collected) > off + cap
            page = collected[off : off + cap]
            page.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
            return {
                "chat_id": (by_uid.get(ckey, {}).get("uin") or ckey) if ctype == "private" else ckey,
                "name": cname,
                "is_group": ctype == "group",
                "returned": len(page),
                "offset": off,
                "has_more": has_more,
                "next_offset": (off + cap) if has_more else None,
                "messages": page,
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def get_context(self, chat: str, msg_id: str, before: int = 10, after: int = 10) -> dict[str, Any]:
        # Fetch recent window for the chat and slice around msg_id cleanly
        res = self.get_messages(chat, limit=300, offset=0)
        msgs = res.get("messages") or []
        idx = next((i for i, m in enumerate(msgs) if str(m.get("msg_id")) == str(msg_id)), None)
        if idx is None:
            raise ValueError(f"Message msg_id={msg_id} not found in recent window of {res.get('name')}")
        lo = max(0, idx - max(0, min(50, int(before))))
        hi = min(len(msgs), idx + max(0, min(50, int(after))) + 1)
        return {
            "chat_id": res["chat_id"],
            "name": res["name"],
            "anchor_msg_id": str(msg_id),
            "messages": msgs[lo:hi],
        }

    def get_group_members(self, chat: str, limit: int = 100) -> dict[str, Any]:
        cap = max(1, min(500, int(limit)))
        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            ctype, gcode, gname = self._resolve_chat_target(chat, by_uid, by_uin, group_map)
            if ctype != "group":
                raise ValueError(f"{chat} is not a group chat")
            if gconn is None:
                return {"chat_id": gcode, "name": gname, "members": []}
            rows = gconn.execute(
                'SELECT "1002", "1000", CAST("20002" AS BLOB), CAST("64003" AS BLOB) '
                'FROM group_member3_fts WHERE "60001"=? OR "60001"=? LIMIT ?',
                (int(gcode) if gcode.isdigit() else gcode, str(gcode), cap),
            ).fetchall()
            members = []
            for muin, muid, mnick, mcard in rows:
                uin = _b2s(muin)
                uid = _b2s(muid)
                nick = _b2s(mnick)
                card = _b2s(mcard)
                members.append(
                    {
                        "uin": uin,
                        "uid": uid,
                        "display_name": card or nick or uin,
                        "nick_name": nick,
                        "group_card": card,
                    }
                )
            return {"chat_id": gcode, "name": gname, "member_count": len(members), "members": members}
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def dump_incremental(
        self,
        *,
        since_sec: int = 0,
        max_messages: int = 500,
        max_sessions: int = 60,
        per_chat_limit: int = 80,
    ) -> dict[str, Any]:
        """Incrementally dump recent DMs + active groups via indexed lookups."""
        try:
            vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        except Exception as exc:
            return {"ok": False, "reason": f"open_failed:{type(exc).__name__}:{exc}", "messages": []}

        cap = max(20, min(2000, int(max_messages)))
        sess_cap = max(1, min(200, int(max_sessions)))
        chat_cap = max(10, min(300, int(per_chat_limit)))
        since_i = max(0, int(since_sec))
        max_ts = since_i
        c2c_msgs: list[dict[str, Any]] = []
        group_msgs: list[dict[str, Any]] = []
        seen_msg_keys: set[str] = set()

        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)

            c2c_rows = mconn.execute(
                f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT ?',
                (max(200, cap),),
            ).fetchall()
            for row in c2c_rows:
                ts_val = int(row[8] or 0)
                if since_i > 0 and ts_val < since_i:
                    continue
                item = self._row_to_message(
                    row,
                    chat_type="private",
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    group_cards=None,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                if not item:
                    continue
                dedup = f"private:{item['msg_id']}"
                if dedup in seen_msg_keys:
                    continue
                seen_msg_keys.add(dedup)
                c2c_msgs.append(item)
                if ts_val > max_ts:
                    max_ts = ts_val

            group_sessions = mconn.execute(
                'SELECT "40021", "40027", "40050" FROM recent_contact_v3_table '
                'WHERE "40010"=2 AND "40050" >= ? ORDER BY "40050" DESC LIMIT ?',
                (since_i, sess_cap),
            ).fetchall()

            for col_21, col_27, _last_ts in group_sessions:
                gcode = _b2s(col_21) or _b2s(col_27)
                if not gcode:
                    continue
                rows = mconn.execute(
                    f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                    (gcode, chat_cap),
                ).fetchall()
                for row in rows:
                    ts_val = int(row[8] or 0)
                    if since_i > 0 and ts_val < since_i:
                        continue
                    item = self._row_to_message(
                        row,
                        chat_type="group",
                        by_uid=by_uid,
                        by_uin=by_uin,
                        group_map=group_map,
                        group_cards=None,
                        self_uin=self_uin,
                        self_uid=self_uid,
                        self_name=self_name,
                    )
                    if not item:
                        continue
                    dedup = f"group:{item['msg_id']}"
                    if dedup in seen_msg_keys:
                        continue
                    seen_msg_keys.add(dedup)
                    group_msgs.append(item)
                    if ts_val > max_ts:
                        max_ts = ts_val
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

        c2c_msgs.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
        group_msgs.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
        c2c_keep = c2c_msgs[-max(100, cap // 3) :]
        grp_budget = max(0, cap - len(c2c_keep))
        grp_keep = group_msgs[-grp_budget:] if grp_budget else []
        messages = sorted(c2c_keep + grp_keep, key=lambda m: (int(m["create_time"]), m["msg_id"]))

        return {
            "ok": True,
            "self_uin": self_uin,
            "self_name": self_name,
            "max_ts_sec": max_ts,
            "messages": messages,
        }

    def search_messages(
        self,
        *,
        query: str = "",
        uin: str = "",
        chat: str = "",
        limit: int = 30,
        group_scan_limit: int = 300,
    ) -> dict[str, Any]:
        """Indexed lookup by person/UIN/chat plus bounded recent tail keyword scan."""
        try:
            vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        except Exception as exc:
            return {"ok": False, "reason": f"open_failed:{type(exc).__name__}:{exc}", "matches": []}

        cap = max(1, min(200, int(limit)))
        q = (query or "").strip()
        ql = q.lower()
        target_uin = (uin or (q if q.isdigit() and len(q) >= 5 else "")).strip()

        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)

            matched_profile: dict[str, str] | None = None
            if target_uin and target_uin in by_uin:
                matched_profile = by_uin[target_uin]
            elif q:
                for rec in by_uin.values():
                    if ql in rec["remark"].lower() or ql in rec["nick"].lower():
                        matched_profile = rec
                        if not target_uin:
                            target_uin = rec["uin"]
                        break

            target_uid = matched_profile["uid"] if matched_profile else ""
            group_cards = self._load_group_cards(gconn, uin=target_uin) if target_uin else {}

            hits: list[dict[str, Any]] = []
            seen_ids: set[str] = set()

            def _collect(row: tuple[Any, ...], ctype: str, require_text_match: bool) -> None:
                item = self._row_to_message(
                    row,
                    chat_type=ctype,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    group_cards=None,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                if not item:
                    return
                if ctype == "group" and target_uin and item["sender_uin"] == target_uin:
                    card = group_cards.get(item["chat_id"])
                    if card:
                        item["sender_card"] = card
                if require_text_match and q:
                    hay = " ".join(
                        [item["text"], item["chat_name"], item["sender_name"], item["sender_uin"], item["chat_id"]]
                    ).lower()
                    if ql not in hay:
                        return
                dedup = f"{ctype}:{item['msg_id']}"
                if dedup in seen_ids:
                    return
                seen_ids.add(dedup)
                hits.append(item)

            if chat:
                ctype, ckey, _cname = self._resolve_chat_target(chat, by_uid, by_uin, group_map)
                if ctype == "group":
                    for r in mconn.execute(
                        f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                        (ckey, max(500, cap * 10)),
                    ).fetchall():
                        _collect(r, "group", require_text_match=bool(q))
                else:
                    for r in mconn.execute(
                        f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT 4000'
                    ).fetchall():
                        if _b2s(r[4]) == ckey:
                            _collect(r, "private", require_text_match=bool(q))
            else:
                if target_uid or target_uin:
                    for r in mconn.execute(
                        f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT 4000'
                    ).fetchall():
                        if (target_uid and (_b2s(r[4]) == target_uid or _b2s(r[3]) == target_uid)) or (
                            target_uin and (_b2s(r[6]) == target_uin or _b2s(r[7]) == target_uin)
                        ):
                            _collect(r, "private", require_text_match=False)

                if target_uin and group_cards:
                    recent_groups: list[tuple[int, str]] = []
                    for gcode in group_cards:
                        top_r = mconn.execute(
                            'SELECT "40050" FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT 1',
                            (gcode,),
                        ).fetchone()
                        if top_r and top_r[0]:
                            recent_groups.append((int(top_r[0]), gcode))
                    recent_groups.sort(reverse=True)
                    for _ts, gcode in recent_groups[:15]:
                        for r in mconn.execute(
                            f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                            (gcode, group_scan_limit),
                        ).fetchall():
                            suin_r = _b2s(r[7])
                            suid_r = _b2s(r[3])
                            if (suin_r == target_uin) or (target_uid and suid_r == target_uid):
                                _collect(r, "group", require_text_match=False)
                            else:
                                dec = decode_40800(r[11])
                                rep = dec.get("reply") or {}
                                mentioned = any(
                                    (m.get("uin") == target_uin) or (target_uid and m.get("uid") == target_uid)
                                    for m in (dec.get("mentions") or [])
                                )
                                replied = (rep.get("uin") == target_uin) or (target_uid and rep.get("uid") == target_uid)
                                if mentioned or replied:
                                    _collect(r, "group", require_text_match=False)

                if q and not q.isdigit():
                    for gcode, gname in group_map.items():
                        if ql in gname.lower():
                            for r in mconn.execute(
                                f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                                (gcode, cap),
                            ).fetchall():
                                _collect(r, "group", require_text_match=False)

                if q and (not target_uin or len(hits) < cap):
                    for tbl, ctype in (("c2c_msg_table", "private"), ("group_msg_table", "group")):
                        for r in mconn.execute(f'SELECT {_MSG_COLS} FROM [{tbl}] ORDER BY "40001" DESC LIMIT 1500').fetchall():
                            _collect(r, ctype, require_text_match=True)

            hits.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]), reverse=True)
            return {
                "ok": True,
                "profile": matched_profile,
                "group_cards": {group_map.get(gc, gc): card for gc, card in group_cards.items() if card},
                "group_count": len(group_cards),
                "count": min(cap, len(hits)),
                "matches": hits[:cap],
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def export_chat(
        self,
        chat: str,
        *,
        fmt: str = "json",
        out_path: str = "",
        period: str = "",
        start_time: str = "",
        end_time: str = "",
        limit: int = 5000,
    ) -> dict[str, Any]:
        """Export local chat history as qq-chat-exporter-compatible JSON, JSONL, or TXT."""
        cap = max(1, min(50_000, int(limit)))
        fmt_l = (fmt or "json").strip().lower()
        if fmt_l not in {"json", "jsonl", "txt"}:
            raise ValueError(f"Unsupported format: {fmt}")

        # Collect paginated chronological messages
        all_msgs: list[dict[str, Any]] = []
        offset = 0
        meta: dict[str, Any] = {}
        while len(all_msgs) < cap:
            batch_lim = min(300, cap - len(all_msgs))
            res = self.get_messages(
                chat,
                limit=batch_lim,
                offset=offset,
                period=period,
                start_time=start_time,
                end_time=end_time,
            )
            if not meta:
                meta = {"chat_id": res["chat_id"], "name": res["name"], "is_group": res["is_group"]}
            batch = res.get("messages") or []
            if not batch:
                break
            all_msgs.extend(batch)
            if not res.get("has_more"):
                break
            offset += batch_lim

        all_msgs.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
        self_uin = all_msgs[0]["self_uin"] if all_msgs else ""
        self_uid = all_msgs[0]["self_uid"] if all_msgs else ""
        self_name = all_msgs[0]["self_name"] if all_msgs else ""

        chat_info = {
            "type": "group" if meta.get("is_group") else "private",
            "name": meta.get("name") or chat,
            "peerUid": str(meta.get("chat_id") or ""),
            "selfUin": self_uin,
            "selfUid": self_uid,
            "selfName": self_name,
        }

        if fmt_l == "json":
            exported_msgs = []
            for m in all_msgs:
                elements = [{"type": "text", "data": {"text": m["text"]}}] if m.get("text") else []
                if m.get("reply_sender_uin") or m.get("reply_sender_uid") or m.get("reply_sender_name"):
                    elements.insert(
                        0,
                        {
                            "type": "reply",
                            "data": {
                                "senderUin": m.get("reply_sender_uin", ""),
                                "senderUid": m.get("reply_sender_uid", ""),
                                "senderName": m.get("reply_sender_name", ""),
                            },
                        },
                    )
                for at in (m.get("mentions") or []):
                    elements.append(
                        {
                            "type": "at",
                            "data": {
                                "uin": at.get("uin", ""),
                                "uid": at.get("uid", ""),
                                "name": at.get("name", ""),
                            },
                        }
                    )
                exported_msgs.append(
                    {
                        "id": m["msg_id"],
                        "timestamp": int(m["create_time"]) * 1000,
                        "time": m["time"],
                        "sender": {
                            "uin": m["sender_uin"],
                            "uid": m["sender_uid"],
                            "nickname": m["sender_name"],
                        },
                        "content": {
                            "text": m["text"],
                            "mentions": m.get("mentions") or [],
                            "elements": elements,
                        },
                    }
                )
            text_out = json.dumps({"chatInfo": chat_info, "messages": exported_msgs}, ensure_ascii=False, indent=2)
        elif fmt_l == "jsonl":
            text_out = "\n".join(json.dumps(m, ensure_ascii=False) for m in all_msgs) + ("\n" if all_msgs else "")
        else:
            lines = [f"[{m['time']}] {m['sender_name']}: {m['text']}" for m in all_msgs]
            text_out = "\n".join(lines) + ("\n" if lines else "")

        if out_path:
            out_p = Path(out_path).expanduser()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(text_out, encoding="utf-8")

        return {
            "ok": True,
            "format": fmt_l,
            "chat": chat_info,
            "exported_count": len(all_msgs),
            "out_path": str(Path(out_path).expanduser()) if out_path else "",
            "bytes": len(text_out.encode("utf-8")),
            **({"content": text_out} if not out_path else {}),
        }
