"""CLI & exporter entrypoint for qq-readonly-mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_SERVER_DIR = Path(__file__).resolve().parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from qq_store import QQReadonlyStore  # noqa: E402


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="Strictly read-only QQNT local database CLI & exporter")
    parser.add_argument("--db-dir", default="", help="Optional path to <uin>/nt_qq/nt_db")
    parser.add_argument("--data-dir", default="", help="Optional key cache directory")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_stat = sub.add_parser("status", help="Show DB unlock and session status")
    p_stat.add_argument("--refresh-keys", action="store_true")

    p_dump = sub.add_parser("dump", help="Dump recent private + group messages incrementally")
    p_dump.add_argument("--since-sec", type=int, default=0)
    p_dump.add_argument("--max-messages", type=int, default=500)
    p_dump.add_argument("--max-sessions", type=int, default=60)

    p_search = sub.add_parser("search", help="Search messages by UIN, chat, or keyword")
    p_search.add_argument("--query", default="")
    p_search.add_argument("--uin", default="")
    p_search.add_argument("--chat", default="")
    p_search.add_argument("--limit", type=int, default=30)

    p_export = sub.add_parser("export", help="Export a chat to JSON, JSONL, or TXT")
    p_export.add_argument("--chat", required=True, help="Group code, group name, UIN, or contact name")
    p_export.add_argument("--format", choices=("json", "jsonl", "txt"), default="json")
    p_export.add_argument("--out", default="", help="Output file path (prints to stdout if omitted)")
    p_export.add_argument("--period", default="")
    p_export.add_argument("--start-time", default="")
    p_export.add_argument("--end-time", default="")
    p_export.add_argument("--limit", type=int, default=5000)

    args = parser.parse_args()
    data_dir = Path(args.data_dir) if args.data_dir.strip() else None
    store = QQReadonlyStore(data_dir=data_dir, db_dir=args.db_dir)

    if args.cmd == "status":
        res = store.status(refresh_keys=args.refresh_keys)
    elif args.cmd == "dump":
        res = store.dump_incremental(
            since_sec=args.since_sec,
            max_messages=args.max_messages,
            max_sessions=args.max_sessions,
        )
    elif args.cmd == "search":
        res = store.search_messages(
            query=args.query,
            uin=args.uin,
            chat=args.chat,
            limit=args.limit,
        )
    else:
        res = store.export_chat(
            args.chat,
            fmt=args.format,
            out_path=args.out,
            period=args.period,
            start_time=args.start_time,
            end_time=args.end_time,
            limit=args.limit,
        )

    sys.stdout.write(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
