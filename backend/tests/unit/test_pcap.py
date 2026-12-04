import struct

import pytest

from psoc.pcap import PcapError, validate_pcap

LIBPCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _write(tmp_path, data, name="a.pcap"):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_valid_libpcap(tmp_path):
    meta = validate_pcap(_write(tmp_path, LIBPCAP_HEADER))
    assert meta["byte_order"] == "little"
    assert meta["size_bytes"] == 24
    assert len(meta["sha256"]) == 64


def test_missing_file(tmp_path):
    with pytest.raises(PcapError, match="없다"):
        validate_pcap(tmp_path / "none.pcap")


def test_directory_rejected(tmp_path):
    with pytest.raises(PcapError, match="일반 파일"):
        validate_pcap(tmp_path)


def test_symlink_rejected(tmp_path):
    real = _write(tmp_path, LIBPCAP_HEADER)
    link = tmp_path / "link.pcap"
    link.symlink_to(real)
    with pytest.raises(PcapError, match="심볼릭"):
        validate_pcap(link)


def test_too_small(tmp_path):
    with pytest.raises(PcapError, match="작다"):
        validate_pcap(_write(tmp_path, b"\xd4\xc3\xb2\xa1"))


def test_pcapng_rejected(tmp_path):
    with pytest.raises(PcapError, match="pcapng"):
        validate_pcap(_write(tmp_path, b"\x0a\x0d\x0d\x0a" + b"\x00" * 40))


def test_bad_magic(tmp_path):
    with pytest.raises(PcapError, match="매직"):
        validate_pcap(_write(tmp_path, b"NOTAPCAP" + b"\x00" * 40))


def test_size_limit(tmp_path):
    with pytest.raises(PcapError, match="상한"):
        validate_pcap(_write(tmp_path, LIBPCAP_HEADER), max_bytes=10)
