"""Pure-Python protobuf wire decoder for QQNT `40800` MsgBody payloads."""

from __future__ import annotations

from typing import Any


def read_varint(buf: bytes, idx: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while idx < n:
        b = buf[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, idx
        shift += 7
        if shift > 70:
            raise ValueError("varint overflow")
    raise ValueError("truncated varint")


def parse_wire(buf: bytes) -> list[tuple[int, int, Any]]:
    idx = 0
    n = len(buf)
    out: list[tuple[int, int, Any]] = []
    while idx < n:
        tag, idx = read_varint(buf, idx)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            val, idx = read_varint(buf, idx)
        elif wt == 2:
            ln, idx = read_varint(buf, idx)
            if idx + ln > n:
                break
            val = buf[idx : idx + ln]
            idx += ln
        elif wt == 5:
            if idx + 4 > n:
                break
            val = buf[idx : idx + 4]
            idx += 4
        elif wt == 1:
            if idx + 8 > n:
                break
            val = buf[idx : idx + 8]
            idx += 8
        else:
            break
        out.append((fn, wt, val))
    return out


def decode_40800(blob: bytes | None) -> dict[str, Any]:
    """Decode QQNT `40800` MsgBody protobuf into text, @mentions, reply targets, and media markers."""
    if not blob:
        return {"text": "", "mentions": [], "reply": None, "content_types": []}
    raw = bytes(blob)
    try:
        top = parse_wire(raw)
    except Exception:
        return {"text": "", "mentions": [], "reply": None, "content_types": []}

    parts: list[str] = []
    mentions: list[dict[str, str]] = []
    seen_mentions: set[tuple[str, str]] = set()
    reply_info: dict[str, str] | None = None
    ctypes_seen: list[int] = []

    for fn, wt, val in top:
        if fn != 40800 or wt != 2:
            continue
        try:
            sub = parse_wire(val)
        except Exception:
            continue
        fields: dict[int, list[Any]] = {}
        for sfn, swt, sv in sub:
            fields.setdefault(sfn, []).append((swt, sv))

        def _first_int(k: int) -> int:
            for swt, sv in fields.get(k, ()):
                if swt == 0:
                    return int(sv)
            return 0

        def _first_str(k: int) -> str:
            for swt, sv in fields.get(k, ()):
                if swt == 2:
                    return bytes(sv).decode("utf-8", errors="replace").strip()
            return ""

        ctype = _first_int(45002)
        if ctype > 0:
            ctypes_seen.append(ctype)

        if ctype == 1:
            txt = _first_str(45101)
            attr = _first_int(45102)
            if attr == 2:
                m_uin = _first_int(45103)
                m_uid = _first_str(45105)
                m_name = txt.lstrip("@").strip()
                key = (str(m_uin or ""), m_uid)
                if (m_uin or m_uid) and key not in seen_mentions:
                    seen_mentions.add(key)
                    mentions.append(
                        {
                            "uin": str(m_uin) if m_uin > 0 else "",
                            "uid": m_uid,
                            "name": m_name,
                        }
                    )
            if txt:
                parts.append(txt)
        elif ctype == 2:
            parts.append("[图片]")
        elif ctype == 3:
            fnm = _first_str(45402)
            parts.append(f"[文件:{fnm}]" if fnm else "[文件]")
        elif ctype == 4:
            parts.append("[语音]")
        elif ctype == 5:
            parts.append("[视频]")
        elif ctype == 6:
            parts.append("[表情]")
        elif ctype == 7:
            q_uid = _first_str(40020)
            q_name = _first_str(47421)
            q_summary = _first_str(47413)
            q_uin_raw = _first_int(47403)
            q_ts_alt = _first_int(47404)
            q_uin = str(q_uin_raw) if (q_ts_alt > 0 and 10_000 <= q_uin_raw < 10_000_000_000) else ""
            if not q_uid and 47710 in fields:
                for swt, sv in fields[47710]:
                    if swt == 2:
                        try:
                            for rfn, rwt, rval in parse_wire(sv):
                                if rfn == 40020 and rwt == 2:
                                    q_uid = bytes(rval).decode("utf-8", errors="replace").strip()
                                    break
                        except Exception:
                            pass
            if q_uid or q_uin or q_name or q_summary:
                reply_info = {"uid": q_uid, "uin": q_uin, "name": q_name, "summary": q_summary}
        elif ctype == 8 or 48153 in fields:
            parts.append(_first_str(48153) or "[通话]")
        elif 47901 in fields:
            parts.append("[合并转发]")
        elif 45851 in fields:
            parts.append("[位置]")
        elif 80900 in fields:
            sys_txt = _first_str(80900)
            if sys_txt:
                parts.append(sys_txt)
        else:
            txt = _first_str(45101)
            if txt:
                parts.append(txt)

    text = "".join(parts).strip()
    if not text and reply_info:
        text = "[回复]"
    return {"text": text, "mentions": mentions, "reply": reply_info, "content_types": ctypes_seen}
