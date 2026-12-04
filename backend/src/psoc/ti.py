"""로컬 위협 정보 CSV 로더. CSV는 외부 입력이므로 모든 행을 검증한다.

형식: `type,value,source,description` (type = ip | domain). 잘못된 행은 건너뛰고 사유를 보고한다.
"""

import csv
import ipaddress
import re
from pathlib import Path

from psoc.models import TIEntry

MAX_CSV_BYTES = 5 * 1024 * 1024
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class TIError(ValueError):
    pass


def normalize_domain(value: str) -> str:
    d = value.strip().lower().rstrip(".")
    if not d or len(d) > 253:
        raise ValueError("도메인 길이 오류")
    labels = d.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise ValueError("도메인 형식 오류")
    return d


def load_indicators(path: str | Path) -> tuple[list[TIEntry], list[tuple[int, str]]]:
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise TIError(f"일반 파일이 아니거나 심볼릭 링크다: {p}")
    if p.stat().st_size > MAX_CSV_BYTES:
        raise TIError("위협 정보 CSV가 크기 상한을 넘는다")

    entries: list[TIEntry] = []
    rejected: list[tuple[int, str]] = []
    seen: set[tuple[str, str]] = set()
    with open(p, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None or not {"type", "value", "source"} <= set(reader.fieldnames):
            raise TIError("헤더에 type,value,source 열이 필요하다")
        for row in reader:
            line_no = reader.line_num
            try:
                kind = (row.get("type") or "").strip().lower()
                raw_value = (row.get("value") or "").strip()
                if kind == "ip":
                    value = str(ipaddress.ip_address(raw_value))
                elif kind == "domain":
                    value = normalize_domain(raw_value)
                else:
                    raise ValueError(f"알 수 없는 type: {kind[:20]!r}")
                entry = TIEntry(
                    type=kind,
                    value=value,
                    source=(row.get("source") or "").strip()[:100] or "unknown",
                    description=(row.get("description") or "").strip()[:300],
                )
            except ValueError as exc:
                rejected.append((line_no, str(exc).splitlines()[0]))
                continue
            if (entry.type, entry.value) in seen:
                rejected.append((line_no, "중복 지표"))
                continue
            seen.add((entry.type, entry.value))
            entries.append(entry)
    return entries, rejected


def match_domain(host: str | None, indicator: str) -> bool:
    """host가 지표 도메인과 같거나 그 하위 도메인이면 True."""
    if not host:
        return False
    h = host.strip().lower().rstrip(".")
    return h == indicator or h.endswith("." + indicator)
