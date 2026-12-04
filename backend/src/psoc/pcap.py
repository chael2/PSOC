"""pcap 파일 검증.

레거시 `legacy-suricata/src/secsim/replay.py`의 `validate_pcap`을 이식했다.
- 목적: 외부 입력(pcap)을 분석기에 넘기기 전에 형식·크기·경로 종류를 검사한다.
- 의존성: 표준 라이브러리만 사용한다.
- 변경: 오류 메시지를 한국어로 바꾸고, 예외 이름을 `PcapError`로 바꿨다.
  Suricata 실행부는 가져오지 않았다. PSOC는 compose 서비스로 실행하고 `subprocess`를 쓰지 않는다.
"""

import hashlib
from pathlib import Path

MAX_PCAP_BYTES = 200 * 1024 * 1024  # 200 MB 상한

_LIBPCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "little",
    b"\xa1\xb2\xc3\xd4": "big",
    b"\x4d\x3c\xb2\xa1": "little",  # 나노초
    b"\xa1\xb2\x3c\x4d": "big",
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class PcapError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_pcap(pcap, max_bytes: int = MAX_PCAP_BYTES) -> dict:
    """고전 libpcap 파일을 검증하고 메타데이터를 돌려준다. 문제가 있으면 PcapError."""
    path = Path(pcap)
    if path.is_symlink():
        raise PcapError(f"심볼릭 링크는 허용하지 않는다: {path}")
    if not path.exists():
        raise PcapError(f"파일이 없다: {path}")
    if not path.is_file():
        raise PcapError(f"일반 파일이 아니다: {path}")

    size = path.stat().st_size
    if size > max_bytes:
        raise PcapError(f"크기 {size}바이트가 상한 {max_bytes}바이트를 넘는다")
    if size < 24:  # libpcap 전역 헤더는 24바이트
        raise PcapError("비어 있거나 libpcap 헤더보다 작다")

    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic == _PCAPNG_MAGIC:
        raise PcapError("pcapng 형식이다. 고전 libpcap(.pcap)만 지원한다")
    if magic not in _LIBPCAP_MAGICS:
        raise PcapError("libpcap 매직 값이 아니다")

    return {
        "path": str(path.resolve()),
        "size_bytes": size,
        "sha256": sha256_file(path),
        "byte_order": _LIBPCAP_MAGICS[magic],
    }
