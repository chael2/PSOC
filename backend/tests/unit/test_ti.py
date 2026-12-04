from pathlib import Path

import pytest

from psoc.ti import TIError, load_indicators, match_domain

FIX = Path(__file__).parent.parent / "fixtures"


def _csv(tmp_path, body):
    p = tmp_path / "ti.csv"
    p.write_text("type,value,source,description\n" + body, encoding="utf-8")
    return p


def test_load_demo_file():
    entries, rejected = load_indicators(FIX / "ti_demo.csv")
    assert rejected == []
    assert {(e.type, e.value) for e in entries} >= {
        ("domain", "malicious.example"),
        ("ip", "203.0.113.66"),
    }


def test_invalid_rows_are_rejected_with_reason(tmp_path):
    p = _csv(
        tmp_path,
        "ip,999.1.1.1,s,bad ip\n"
        "domain,bad_domain!.example,s,bad chars\n"
        "hash,abc,s,unknown type\n"
        "domain,Dup.Example.,s,ok\n"
        "domain,dup.example,s,duplicate\n"
        "ip,203.0.113.5,s,ok\n",
    )
    entries, rejected = load_indicators(p)
    assert [(e.type, e.value) for e in entries] == [
        ("domain", "dup.example"),
        ("ip", "203.0.113.5"),
    ]
    assert len(rejected) == 4


def test_missing_header_and_symlink(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(TIError):
        load_indicators(bad)
    link = tmp_path / "link.csv"
    link.symlink_to(FIX / "ti_demo.csv")
    with pytest.raises(TIError):
        load_indicators(link)


def test_domain_match_includes_subdomains_but_not_suffix_lookalikes():
    assert match_domain("malicious.example", "malicious.example")
    assert match_domain("a.b.Malicious.example.", "malicious.example")
    assert not match_domain("notmalicious.example", "malicious.example")
    assert not match_domain(None, "malicious.example")
