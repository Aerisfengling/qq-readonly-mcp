"""Optional local metadata sidecar index for fast historical sender queries.

Stores zero message bodies — only (chat_type, chat_id, msg_id, msg_seq, ts,
sender_uin, sender_uid) tuples and observed nickname/group-card snapshots so
person-only and former-member queries resolve in milliseconds without scanning
multi-gigabyte encrypted SQLite tables.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "1"
_BATCH_SIZE = 2000


def _b2s(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", errors="replace").strip()
    return str(val).strip()


def _int_or_str(val: str) -> int | str:
    return int(val) if val.isdigit() else val


class SenderIndex:
    """Manages ~/.qq-readonly-mcp/sender_index.sqlite cleanly and incrementally."""

    def __init__(self, index_path: Path) -> None:
        self.path = index_path

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        return conn

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS index_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chat_watermarks (
                chat_type TEXT NOT NULL,
                chat_key TEXT NOT NULL,
                last_seq INTEGER NOT NULL DEFAULT -1,
                last_ts INTEGER NOT NULL DEFAULT -1,
                row_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (chat_type, chat_key)
            );
            CREATE TABLE IF NOT EXISTS msg_meta (
                chat_type TEXT NOT NULL,
                chat_id TEXT NOT NULL,
                chat_key TEXT NOT NULL,
                msg_id INTEGER NOT NULL,
                msg_seq INTEGER NOT NULL,
                ts INTEGER NOT NULL,
                sender_uin TEXT NOT NULL,
                sender_uid TEXT NOT NULL,
                PRIMARY KEY (chat_type, msg_id)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS idx_mm_sender_uin_ts ON msg_meta(sender_uin, ts, msg_id);
            CREATE INDEX IF NOT EXISTS idx_mm_sender_uid_ts ON msg_meta(sender_uid, ts, msg_id);
            CREATE INDEX IF NOT EXISTS idx_mm_chat_ts ON msg_meta(chat_type, chat_id, ts, msg_id);
            CREATE INDEX IF NOT EXISTS idx_mm_ts ON msg_meta(ts, msg_id);

            CREATE TABLE IF NOT EXISTS sender_aliases (
                sender_uin TEXT NOT NULL,
                sender_uid TEXT NOT NULL,
                name_norm TEXT NOT NULL,
                name_raw TEXT NOT NULL,
                chat_id TEXT NOT NULL,
                PRIMARY KEY (sender_uin, sender_uid, name_norm, chat_id)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS idx_sa_name_norm ON sender_aliases(name_norm);
            """
        )

    def _get_meta(self, conn: sqlite3.Connection) -> dict[str, str]:
        try:
            rows = conn.execute("SELECT key, value FROM index_meta").fetchall()
            return {str(k): str(v) for k, v in rows}
        except sqlite3.Error:
            return {}

    def is_ready(self) -> bool:
        if not self.path.is_file():
            return False
        try:
            conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=5.0)
        except sqlite3.Error:
            return False
        try:
            meta = self._get_meta(conn)
            return meta.get("ready") == "1" and meta.get("schema_version") == SCHEMA_VERSION
        finally:
            conn.close()

    def status(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {
                "exists": False,
                "ready": False,
                "path": str(self.path),
                "indexed_rows": 0,
                "indexed_chats": 0,
                "alias_count": 0,
                "updated_at": 0,
                "size_bytes": 0,
            }
        try:
            size_bytes = self.path.stat().st_size
        except OSError:
            size_bytes = 0
        try:
            conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=5.0)
        except sqlite3.Error:
            return {
                "exists": True,
                "ready": False,
                "path": str(self.path),
                "indexed_rows": 0,
                "indexed_chats": 0,
                "alias_count": 0,
                "updated_at": 0,
                "size_bytes": size_bytes,
            }
        try:
            meta = self._get_meta(conn)
            rows_cnt = conn.execute("SELECT COUNT(*) FROM msg_meta").fetchone()[0]
            chats_cnt = conn.execute("SELECT COUNT(*) FROM chat_watermarks").fetchone()[0]
            alias_cnt = conn.execute("SELECT COUNT(*) FROM sender_aliases").fetchone()[0]
            return {
                "exists": True,
                "ready": meta.get("ready") == "1" and meta.get("schema_version") == SCHEMA_VERSION,
                "path": str(self.path),
                "indexed_rows": int(rows_cnt),
                "indexed_chats": int(chats_cnt),
                "alias_count": int(alias_cnt),
                "updated_at": int(meta.get("updated_at") or 0),
                "size_bytes": size_bytes,
            }
        except sqlite3.Error:
            return {
                "exists": True,
                "ready": False,
                "path": str(self.path),
                "indexed_rows": 0,
                "indexed_chats": 0,
                "alias_count": 0,
                "updated_at": 0,
                "size_bytes": size_bytes,
            }
        finally:
            conn.close()

    @staticmethod
    def _resolve_ids(
        suin: str,
        suid: str,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
    ) -> tuple[str, str]:
        if suin == "0":
            suin = ""
        if not suin and suid and suid in by_uid:
            suin = by_uid[suid].get("uin", "")
        if not suid and suin and suin in by_uin:
            suid = by_uin[suin].get("uid", "")
        return suin, suid

    @staticmethod
    def _flush_batches(
        conn: sqlite3.Connection,
        msg_batch: list[tuple[str, str, str, int, int, int, str, str]],
        alias_batch: list[tuple[str, str, str, str, str]],
    ) -> None:
        if msg_batch:
            conn.executemany(
                "INSERT OR IGNORE INTO msg_meta "
                "(chat_type, chat_id, chat_key, msg_id, msg_seq, ts, sender_uin, sender_uid) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                msg_batch,
            )
            msg_batch.clear()
        if alias_batch:
            conn.executemany(
                "INSERT OR IGNORE INTO sender_aliases "
                "(sender_uin, sender_uid, name_norm, name_raw, chat_id) "
                "VALUES (?, ?, ?, ?, ?)",
                alias_batch,
            )
            alias_batch.clear()

    def _index_one_group(
        self,
        conn: sqlite3.Connection,
        mconn: Any,
        gcode: str,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        seen_aliases: set[tuple[str, str, str, str]],
    ) -> int:
        wm = conn.execute(
            "SELECT last_seq, last_ts, row_count FROM chat_watermarks WHERE chat_type='group' AND chat_key=?",
            (gcode,),
        ).fetchone()
        last_seq = int(wm[0]) if wm else -1
        max_seq = last_seq
        max_ts = int(wm[1]) if wm else -1
        prev_count = int(wm[2]) if wm else 0

        key_param = _int_or_str(gcode)
        if last_seq >= 0:
            cur = mconn.execute(
                'SELECT "40001", "40003", "40011", "40013", "40020", "40033", "40050", '
                'CAST("40090" AS BLOB), CAST("40093" AS BLOB) '
                'FROM group_msg_table WHERE "40027"=? AND "40003">=? ORDER BY "40003" ASC',
                (key_param, last_seq),
            )
        else:
            cur = mconn.execute(
                'SELECT "40001", "40003", "40011", "40013", "40020", "40033", "40050", '
                'CAST("40090" AS BLOB), CAST("40093" AS BLOB) '
                'FROM group_msg_table WHERE "40027"=? ORDER BY "40003" ASC',
                (key_param,),
            )

        msg_batch: list[tuple[str, str, str, int, int, int, str, str]] = []
        alias_batch: list[tuple[str, str, str, str, str]] = []
        seen_rows = 0

        for msg_id, msg_seq, msg_type, direction, suid_raw, suin_raw, ts_raw, b90, b93 in cur:
            seq_i = int(msg_seq or 0)
            ts_i = int(ts_raw or 0)
            if seq_i > max_seq:
                max_seq = seq_i
            if ts_i > max_ts:
                max_ts = ts_i
            if int(msg_type or 0) == 5 or int(direction or 0) == 3 or ts_i <= 0:
                continue

            suin, suid = self._resolve_ids(_b2s(suin_raw), _b2s(suid_raw), by_uid, by_uin)
            if not suin and not suid:
                continue

            msg_batch.append(("group", gcode, gcode, int(msg_id), seq_i, ts_i, suin, suid))
            seen_rows += 1

            for raw_name, scope_cid in ((_b2s(b90), ""), (_b2s(b93), gcode)):
                if raw_name:
                    norm = raw_name.lower()
                    ak = (suin, suid, norm, scope_cid)
                    if ak not in seen_aliases:
                        seen_aliases.add(ak)
                        alias_batch.append((suin, suid, norm, raw_name, scope_cid))

            if len(msg_batch) >= _BATCH_SIZE:
                self._flush_batches(conn, msg_batch, alias_batch)

        self._flush_batches(conn, msg_batch, alias_batch)
        if max_seq >= 0 or seen_rows > 0:
            total_grp = conn.execute(
                "SELECT COUNT(*) FROM msg_meta WHERE chat_type='group' AND chat_key=?",
                (gcode,),
            ).fetchone()[0]
            conn.execute(
                "INSERT INTO chat_watermarks (chat_type, chat_key, last_seq, last_ts, row_count) "
                "VALUES ('group', ?, ?, ?, ?) "
                "ON CONFLICT(chat_type, chat_key) DO UPDATE SET "
                "last_seq=excluded.last_seq, last_ts=excluded.last_ts, row_count=excluded.row_count",
                (gcode, max_seq, max_ts, int(total_grp)),
            )
            conn.commit()
            return max(0, int(total_grp) - prev_count)
        return 0

    def _index_c2c_partition(
        self,
        conn: sqlite3.Connection,
        mconn: Any,
        c2c_key: int | None,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        c2c_id_to_peer: dict[int, tuple[str, str]],
        seen_aliases: set[tuple[str, str, str, str]],
    ) -> int:
        wm_key = str(c2c_key) if c2c_key is not None else "__all__"
        wm = conn.execute(
            "SELECT last_seq, last_ts, row_count FROM chat_watermarks WHERE chat_type='private' AND chat_key=?",
            (wm_key,),
        ).fetchone()
        last_ts = int(wm[1]) if wm else -1
        max_ts = last_ts
        max_seq = int(wm[0]) if wm else -1
        prev_count = int(wm[2]) if wm else 0

        if c2c_key is not None:
            if last_ts >= 0:
                cur = mconn.execute(
                    'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                    'CAST("40090" AS BLOB), "40027" '
                    'FROM c2c_msg_table WHERE "40027"=? AND "40050">=? ORDER BY "40050" ASC',
                    (c2c_key, last_ts),
                )
            else:
                cur = mconn.execute(
                    'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                    'CAST("40090" AS BLOB), "40027" '
                    'FROM c2c_msg_table WHERE "40027"=? ORDER BY "40050" ASC',
                    (c2c_key,),
                )
        else:
            if last_ts >= 0:
                cur = mconn.execute(
                    'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                    'CAST("40090" AS BLOB), "40027" '
                    'FROM c2c_msg_table WHERE "40050">=? ORDER BY "40050" ASC',
                    (last_ts,),
                )
            else:
                cur = mconn.execute(
                    'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                    'CAST("40090" AS BLOB), "40027" '
                    'FROM c2c_msg_table ORDER BY "40050" ASC'
                )

        msg_batch: list[tuple[str, str, str, int, int, int, str, str]] = []
        alias_batch: list[tuple[str, str, str, str, str]] = []
        seen_rows = 0

        for msg_id, msg_seq, msg_type, direction, suid_raw, puid_raw, puin_raw, suin_raw, ts_raw, b90, cat_raw in cur:
            seq_i = int(msg_seq or 0)
            ts_i = int(ts_raw or 0)
            if seq_i > max_seq:
                max_seq = seq_i
            if ts_i > max_ts:
                max_ts = ts_i
            if int(msg_type or 0) == 5 or int(direction or 0) == 3 or ts_i <= 0:
                continue

            suin, suid = self._resolve_ids(_b2s(suin_raw), _b2s(suid_raw), by_uid, by_uin)
            if not suin and not suid:
                continue

            puid = _b2s(puid_raw)
            puin = _b2s(puin_raw)
            if puin == "0":
                puin = ""
            if not puin and c2c_key is not None and c2c_key in c2c_id_to_peer:
                mp_uid, mp_uin = c2c_id_to_peer[c2c_key]
                puid = puid or mp_uid
                puin = puin or mp_uin
            if not puin and puid and puid in by_uid:
                puin = by_uid[puid].get("uin", "")
            chat_id = puin or puid
            if not chat_id:
                continue

            part_key = str(cat_raw) if cat_raw is not None else wm_key
            msg_batch.append(("private", chat_id, part_key, int(msg_id), seq_i, ts_i, suin, suid))
            seen_rows += 1

            raw_name = _b2s(b90)
            if raw_name:
                norm = raw_name.lower()
                ak = (suin, suid, norm, "")
                if ak not in seen_aliases:
                    seen_aliases.add(ak)
                    alias_batch.append((suin, suid, norm, raw_name, ""))

            if len(msg_batch) >= _BATCH_SIZE:
                self._flush_batches(conn, msg_batch, alias_batch)

        self._flush_batches(conn, msg_batch, alias_batch)
        if max_ts >= 0 or seen_rows > 0:
            if c2c_key is not None:
                total_cnt = conn.execute(
                    "SELECT COUNT(*) FROM msg_meta WHERE chat_type='private' AND chat_key=?",
                    (wm_key,),
                ).fetchone()[0]
            else:
                total_cnt = conn.execute("SELECT COUNT(*) FROM msg_meta WHERE chat_type='private'").fetchone()[0]
            conn.execute(
                "INSERT INTO chat_watermarks (chat_type, chat_key, last_seq, last_ts, row_count) "
                "VALUES ('private', ?, ?, ?, ?) "
                "ON CONFLICT(chat_type, chat_key) DO UPDATE SET "
                "last_seq=excluded.last_seq, last_ts=excluded.last_ts, row_count=excluded.row_count",
                (wm_key, max_seq, max_ts, int(total_cnt)),
            )
            conn.commit()
            return max(0, int(total_cnt) - prev_count)
        return 0

    def build_or_update(
        self,
        mconn: Any,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        c2c_id_to_peer: dict[int, tuple[str, str]],
        group_codes: list[str],
        rebuild: bool = False,
        progress_cb: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        conn = self._connect()
        try:
            if rebuild:
                conn.executescript(
                    """
                    DROP TABLE IF EXISTS msg_meta;
                    DROP TABLE IF EXISTS sender_aliases;
                    DROP TABLE IF EXISTS chat_watermarks;
                    DROP TABLE IF EXISTS index_meta;
                    """
                )
            self._init_schema(conn)
            conn.execute(
                "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('schema_version', ?)",
                (SCHEMA_VERSION,),
            )
            conn.commit()

            seen_aliases: set[tuple[str, str, str, str]] = set()
            added_group_rows = 0
            total_groups = len(group_codes)
            for idx, gcode in enumerate(group_codes, start=1):
                added_group_rows += self._index_one_group(
                    conn,
                    mconn,
                    gcode,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    seen_aliases=seen_aliases,
                )
                if progress_cb and (idx == 1 or idx % 25 == 0 or idx == total_groups):
                    progress_cb(f"groups {idx}/{total_groups} (+{added_group_rows} rows)")

            added_c2c_rows = 0
            if c2c_id_to_peer:
                c2c_keys = sorted(c2c_id_to_peer.keys())
                total_c2c = len(c2c_keys)
                for idx, sid in enumerate(c2c_keys, start=1):
                    added_c2c_rows += self._index_c2c_partition(
                        conn,
                        mconn,
                        sid,
                        by_uid=by_uid,
                        by_uin=by_uin,
                        c2c_id_to_peer=c2c_id_to_peer,
                        seen_aliases=seen_aliases,
                    )
                if progress_cb:
                    progress_cb(f"c2c sessions {total_c2c}/{total_c2c} (+{added_c2c_rows} rows)")
            else:
                added_c2c_rows += self._index_c2c_partition(
                    conn,
                    mconn,
                    None,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    c2c_id_to_peer={},
                    seen_aliases=seen_aliases,
                )
                if progress_cb:
                    progress_cb(f"c2c full partition (+{added_c2c_rows} rows)")

            now_i = int(time.time())
            total_rows = int(conn.execute("SELECT COUNT(*) FROM msg_meta").fetchone()[0])
            alias_cnt = int(conn.execute("SELECT COUNT(*) FROM sender_aliases").fetchone()[0])
            existing_meta = self._get_meta(conn)
            built_at = existing_meta.get("built_at") or str(now_i)
            for k, v in (
                ("ready", "1"),
                ("built_at", built_at),
                ("updated_at", str(now_i)),
                ("total_rows", str(total_rows)),
                ("group_count", str(total_groups)),
                ("c2c_count", str(len(c2c_id_to_peer))),
            ):
                conn.execute("INSERT OR REPLACE INTO index_meta(key, value) VALUES (?, ?)", (k, v))
            conn.commit()
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": True,
                "path": str(self.path),
                "rebuilt": rebuild,
                "groups_scanned": total_groups,
                "c2c_sessions_scanned": len(c2c_id_to_peer),
                "added_rows": added_group_rows + added_c2c_rows,
                "total_rows": total_rows,
                "alias_count": alias_cnt,
                "elapsed_ms": elapsed_ms,
                "size_bytes": self.path.stat().st_size if self.path.is_file() else 0,
            }
        finally:
            conn.close()

    def catch_up_recent(
        self,
        mconn: Any,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        uid_to_c2c_id: dict[str, int],
        c2c_id_to_peer: dict[int, tuple[str, str]],
    ) -> int:
        if not self.is_ready():
            return 0
        conn = self._connect()
        try:
            meta = self._get_meta(conn)
            updated_at = int(meta.get("updated_at") or 0)
            since = max(0, updated_at - 120)
            rows = mconn.execute(
                'SELECT "40010", "40021", "40027", "40030" FROM recent_contact_v3_table '
                'WHERE "40050" >= ? ORDER BY "40050" DESC LIMIT 80',
                (since,),
            ).fetchall()

            seen_aliases: set[tuple[str, str, str, str]] = set()
            added = 0
            did_full_c2c = False
            for kind, col_21, col_27, _col_30 in rows:
                k = int(kind or 0)
                if k == 2:
                    gcode = _b2s(col_21) or _b2s(col_27)
                    if gcode:
                        added += self._index_one_group(
                            conn,
                            mconn,
                            gcode,
                            by_uid=by_uid,
                            by_uin=by_uin,
                            seen_aliases=seen_aliases,
                        )
                elif k == 1:
                    puid = _b2s(col_21)
                    sid = uid_to_c2c_id.get(puid)
                    if sid is not None:
                        added += self._index_c2c_partition(
                            conn,
                            mconn,
                            sid,
                            by_uid=by_uid,
                            by_uin=by_uin,
                            c2c_id_to_peer=c2c_id_to_peer,
                            seen_aliases=seen_aliases,
                        )
                    elif not c2c_id_to_peer and not did_full_c2c:
                        did_full_c2c = True
                        added += self._index_c2c_partition(
                            conn,
                            mconn,
                            None,
                            by_uid=by_uid,
                            by_uin=by_uin,
                            c2c_id_to_peer={},
                            seen_aliases=seen_aliases,
                        )

            now_i = int(time.time())
            conn.execute("INSERT OR REPLACE INTO index_meta(key, value) VALUES ('updated_at', ?)", (str(now_i),))
            if added > 0:
                total_rows = int(conn.execute("SELECT COUNT(*) FROM msg_meta").fetchone()[0])
                conn.execute("INSERT OR REPLACE INTO index_meta(key, value) VALUES ('total_rows', ?)", (str(total_rows),))
            conn.commit()
            return added
        finally:
            conn.close()

    def resolve_aliases(
        self,
        name_tokens: list[str],
        *,
        chat_ids: set[str] | None = None,
    ) -> tuple[set[str], set[str]]:
        uins: set[str] = set()
        uids: set[str] = set()
        if not name_tokens or not self.is_ready():
            return uins, uids
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=10.0)
        try:
            for tok in name_tokens:
                tl = tok.strip().lower()
                if not tl:
                    continue
                params: list[Any] = [f"%{tl}%"]
                sql = "SELECT DISTINCT sender_uin, sender_uid FROM sender_aliases WHERE name_norm LIKE ?"
                if chat_ids:
                    placeholders = ",".join("?" for _ in chat_ids)
                    sql += f" AND (chat_id = '' OR chat_id IN ({placeholders}))"
                    params.extend(sorted(chat_ids))
                sql += " LIMIT 200"
                for suin, suid in conn.execute(sql, params).fetchall():
                    if suin:
                        uins.add(str(suin))
                    if suid:
                        uids.add(str(suid))
            # Cross-expand known UIN<->UID links inside msg_meta so rows missing one field still match
            if uins or uids:
                clauses: list[str] = []
                params2: list[Any] = []
                if uins:
                    clauses.append(f"sender_uin IN ({','.join('?' for _ in uins)})")
                    params2.extend(sorted(uins))
                if uids:
                    clauses.append(f"sender_uid IN ({','.join('?' for _ in uids)})")
                    params2.extend(sorted(uids))
                for suin, suid in conn.execute(
                    f"SELECT DISTINCT sender_uin, sender_uid FROM msg_meta WHERE {' OR '.join(clauses)} LIMIT 100",
                    params2,
                ).fetchall():
                    if suin:
                        uins.add(str(suin))
                    if suid:
                        uids.add(str(suid))
        finally:
            conn.close()
        return uins, uids

    def query_candidates(
        self,
        *,
        chat_scope: str = "all",
        group_ids: set[str] | None = None,
        private_ids: set[str] | None = None,
        sender_uins: set[str] | None = None,
        sender_uids: set[str] | None = None,
        time_ranges: list[tuple[int | None, int | None]] | None = None,
        limit: int = 100,
        offset: int = 0,
        order: str = "desc",
    ) -> tuple[list[tuple[str, int]], bool]:
        if not self.is_ready():
            return [], False
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=15.0)
        try:
            where: list[str] = []
            params: list[Any] = []

            if chat_scope == "group":
                where.append("chat_type = 'group'")
            elif chat_scope == "private":
                where.append("chat_type = 'private'")

            if group_ids is not None or private_ids is not None:
                c_parts: list[str] = []
                if group_ids:
                    c_parts.append(f"(chat_type='group' AND chat_id IN ({','.join('?' for _ in group_ids)}))")
                    params.extend(sorted(group_ids))
                if private_ids:
                    c_parts.append(f"(chat_type='private' AND chat_id IN ({','.join('?' for _ in private_ids)}))")
                    params.extend(sorted(private_ids))
                if not c_parts:
                    return [], False
                where.append("(" + " OR ".join(c_parts) + ")")

            if sender_uins is not None or sender_uids is not None:
                s_parts: list[str] = []
                if sender_uins:
                    s_parts.append(f"sender_uin IN ({','.join('?' for _ in sender_uins)})")
                    params.extend(sorted(sender_uins))
                if sender_uids:
                    s_parts.append(f"sender_uid IN ({','.join('?' for _ in sender_uids)})")
                    params.extend(sorted(sender_uids))
                if not s_parts:
                    return [], False
                where.append("(" + " OR ".join(s_parts) + ")")

            if time_ranges:
                t_parts: list[str] = []
                for s_ts, e_ts in time_ranges:
                    sub: list[str] = []
                    if s_ts is not None:
                        sub.append("ts >= ?")
                        params.append(int(s_ts))
                    if e_ts is not None:
                        sub.append("ts <= ?")
                        params.append(int(e_ts))
                    if sub:
                        t_parts.append("(" + " AND ".join(sub) + ")")
                if t_parts:
                    where.append("(" + " OR ".join(t_parts) + ")")

            where_sql = ("WHERE " + " AND ".join(where)) if where else ""
            dir_sql = "ASC" if str(order).lower() == "asc" else "DESC"
            fetch_lim = max(1, int(limit)) + 1
            sql = (
                f"SELECT chat_type, msg_id FROM msg_meta {where_sql} "
                f"ORDER BY ts {dir_sql}, msg_id {dir_sql} LIMIT ? OFFSET ?"
            )
            params.extend([fetch_lim, max(0, int(offset))])
            rows = conn.execute(sql, params).fetchall()
            has_more = len(rows) > int(limit)
            items = [(str(ct), int(mid)) for ct, mid in rows[: int(limit)]]
            return items, has_more
        finally:
            conn.close()
