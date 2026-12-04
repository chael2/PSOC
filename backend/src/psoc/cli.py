"""PSOC 명령줄 인터페이스."""

import argparse
import sys

from psoc.correlate import DEFAULT_WINDOW_SECONDS, run_correlation
from psoc.ingest import IngestError, ingest_eve
from psoc.report import render_detail, render_list
from psoc.store import Store
from psoc.ti import TIError, load_indicators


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


def _cmd_correlate(args) -> int:
    try:
        indicators, rejected = load_indicators(args.ti)
    except TIError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2
    for line_no, reason in rejected:
        print(f"  위협 정보 {line_no}행 건너뜀: {reason}", file=sys.stderr)
    store = Store(args.db)
    try:
        incidents = run_correlation(store, indicators, args.window)
    finally:
        store.close()
    print(f"위협 정보 {len(indicators)}건 사용, 인시던트 {len(incidents)}건 생성")
    return 0


def _cmd_report(args) -> int:
    store = Store(args.db)
    try:
        if args.incident:
            inc = store.get_incident(args.incident)
            if inc is None:
                print(f"오류: 인시던트가 없다: {args.incident[:40]}", file=sys.stderr)
                return 2
            print(
                render_detail(
                    inc, store.incident_events(args.incident), store.incident_matches(args.incident)
                )
            )
        else:
            print(render_list(store.list_incidents()))
    finally:
        store.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="psoc")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ingest", help="eve.json을 정규화해 SQLite에 저장")
    p.add_argument("--eve", required=True)
    p.add_argument("--db", required=True)
    p.set_defaults(func=_cmd_ingest)

    p = sub.add_parser("correlate", help="이벤트를 묶고 위협 정보와 대조해 인시던트 생성")
    p.add_argument("--db", required=True)
    p.add_argument("--ti", required=True, help="위협 정보 CSV")
    p.add_argument("--window", type=int, default=DEFAULT_WINDOW_SECONDS, help="묶음 간격(초)")
    p.set_defaults(func=_cmd_correlate)

    p = sub.add_parser("report", help="인시던트 목록 또는 상세 출력")
    p.add_argument("--db", required=True)
    p.add_argument("--incident", help="상세를 볼 인시던트 ID")
    p.set_defaults(func=_cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
