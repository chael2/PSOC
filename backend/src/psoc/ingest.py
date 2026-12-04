"""eve.json 파일을 읽어 정규화하고 저장한다."""

from pathlib import Path

from psoc.normalize.suricata import InvalidLine, UnsupportedEvent, normalize_line
from psoc.pcap import sha256_file
from psoc.store import Store

MAX_EVE_BYTES = 100 * 1024 * 1024


class IngestError(ValueError):
    pass


def ingest_eve(eve_path: str | Path, store: Store, *, source_id: str = "suricata-offline") -> dict:
    path = Path(eve_path)
    if path.is_symlink() or not path.is_file():
        raise IngestError(f"일반 파일이 아니거나 심볼릭 링크다: {path}")
    if path.stat().st_size > MAX_EVE_BYTES:
        raise IngestError("eve.json이 크기 상한을 넘는다")

    digest = sha256_file(path)
    ingest_id = store.begin_ingest(source_id=source_id, file_path=str(path), file_sha256=digest)
    counts = {"lines_total": 0, "stored": 0, "duplicates": 0, "unsupported": 0, "invalid": 0}
    invalid_lines: list[tuple[int, str]] = []

    with open(path, "rb") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.rstrip(b"\r\n")
            if not raw.strip():
                continue
            counts["lines_total"] += 1
            try:
                ev = normalize_line(raw, source_id=source_id, file_sha256=digest, line_no=line_no)
            except UnsupportedEvent:
                counts["unsupported"] += 1
                continue
            except InvalidLine as exc:
                counts["invalid"] += 1
                invalid_lines.append((line_no, str(exc)))
                continue
            counts["stored" if store.insert_event(ev, ingest_id) else "duplicates"] += 1

    store.finish_ingest(ingest_id, counts)
    return {**counts, "ingest_id": ingest_id, "file_sha256": digest, "invalid_lines": invalid_lines}
