"""PSOC 명령줄 인터페이스."""

import argparse
import sys

from psoc.ingest import IngestError, ingest_eve
from psoc.store import Store


def _cmd_ingest(args) -> int:
    store = Store(args.db)
    try:
        r = ingest_eve(args.eve, store)
    except IngestError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2
    finally:
        store.close()
    print(
        f"ingest #{r['ingest_id']}: 줄 {r['lines_total']}, 저장 {r['stored']}, "
        f"중복 {r['duplicates']}, 미지원 {r['unsupported']}, 잘못된 줄 {r['invalid']}"
    )
    for line_no, reason in r["invalid_lines"][:10]:
        print(f"  잘못된 줄 {line_no}: {reason}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="psoc")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ingest", help="eve.json을 정규화해 SQLite에 저장")
    p.add_argument("--eve", required=True)
    p.add_argument("--db", required=True)
    p.set_defaults(func=_cmd_ingest)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
