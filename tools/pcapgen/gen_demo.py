"""합성 데모 pcap 생성기.

실제 악성코드나 외부 공격 트래픽은 쓰지 않는다. 주소는 RFC 1918(10.10.0.0/16)과
RFC 5737(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), 도메인은 RFC 2606 예약 이름만 쓴다.
시각, 포트, 시퀀스 번호를 모두 고정해서 같은 입력에서 같은 pcap이 나온다.

시나리오 (docs/design/mvp-plan.md §5.4):
  A 10.10.0.15   update.malicious.example 조회 후 203.0.113.66으로 표지 요청 2회 (비콘 모사)
  B 10.10.0.22   www.example.com 조회와 일반 요청 (정상, 인시던트가 되면 안 된다)
  C 198.51.100.7 내부 웹 서버 10.10.0.80으로 SQLi 형태 요청 3회
"""

import sys
from datetime import UTC, datetime

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap

BASE = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC).timestamp()
RESOLVER = "10.10.0.53"
MAC = {"client": "02:00:00:00:00:01", "server": "02:00:00:00:00:02"}


def _stamp(pkt, t):
    pkt.time = t
    return pkt


def dns_lookup(pkts, t, client, sport, qname, answer, txid):
    eth_c = Ether(src=MAC["client"], dst=MAC["server"])
    eth_s = Ether(src=MAC["server"], dst=MAC["client"])
    query = (
        eth_c
        / IP(src=client, dst=RESOLVER)
        / UDP(sport=sport, dport=53)
        / DNS(id=txid, rd=1, qd=DNSQR(qname=qname))
    )
    reply = (
        eth_s
        / IP(src=RESOLVER, dst=client)
        / UDP(sport=53, dport=sport)
        / DNS(
            id=txid,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname=qname),
            an=DNSRR(rrname=qname, type="A", ttl=300, rdata=answer),
        )
    )
    pkts.append(_stamp(query, t))
    pkts.append(_stamp(reply, t + 0.02))
    return t + 0.05


def http_exchange(pkts, t, client, server, sport, dport, request, response):
    c = Ether(src=MAC["client"], dst=MAC["server"]) / IP(src=client, dst=server)
    s = Ether(src=MAC["server"], dst=MAC["client"]) / IP(src=server, dst=client)
    cseq, sseq = 1000, 5000

    def c_tcp(flags, seq, ack, payload=b""):
        p = c / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
        return p / Raw(payload) if payload else p

    def s_tcp(flags, seq, ack, payload=b""):
        p = s / TCP(sport=dport, dport=sport, flags=flags, seq=seq, ack=ack)
        return p / Raw(payload) if payload else p

    steps = [
        c_tcp("S", cseq, 0),
        s_tcp("SA", sseq, cseq + 1),
        c_tcp("A", cseq + 1, sseq + 1),
        c_tcp("PA", cseq + 1, sseq + 1, request),
        s_tcp("A", sseq + 1, cseq + 1 + len(request)),
        s_tcp("PA", sseq + 1, cseq + 1 + len(request), response),
        c_tcp("A", cseq + 1 + len(request), sseq + 1 + len(response)),
        c_tcp("FA", cseq + 1 + len(request), sseq + 1 + len(response)),
        s_tcp("FA", sseq + 1 + len(response), cseq + 2 + len(request)),
        c_tcp("A", cseq + 2 + len(request), sseq + 2 + len(response)),
    ]
    for i, p in enumerate(steps):
        pkts.append(_stamp(p, t + i * 0.002))
    return t + 0.05


def get_request(host, path, agent):
    return (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nAccept: */*\r\n\r\n"
    ).encode()


def ok_response(body=b"ok"):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )


def build():
    pkts = []

    # A: 악성 도메인 조회 후 표지 요청 2회
    a, c2 = "10.10.0.15", "203.0.113.66"
    t = dns_lookup(pkts, BASE, a, 40001, "update.malicious.example", c2, 0x1001)
    for n, off in enumerate((1.0, 61.0)):
        req = get_request("update.malicious.example", f"/psoc-canary/beacon?seq={n}", "psoc-demo-agent/1.0")
        http_exchange(pkts, BASE + off, a, c2, 41000 + n, 80, req, ok_response())

    # B: 정상 트래픽
    b, web = "10.10.0.22", "198.51.100.20"
    dns_lookup(pkts, BASE + 30, b, 40002, "www.example.com", web, 0x1002)
    req = get_request("www.example.com", "/index.html", "Mozilla/5.0 (demo)")
    http_exchange(pkts, BASE + 31, b, web, 42000, 80, req, ok_response(b"<html></html>"))

    # C: 외부 주소에서 내부 웹 서버로 SQLi 형태 요청 3회
    attacker, intranet = "198.51.100.7", "10.10.0.80"
    for n in range(3):
        path = f"/login.php?id={n}%27%20OR%20%271%27=%271"
        req = get_request("intranet.example", path, "psoc-demo-scanner/1.0")
        http_exchange(pkts, BASE + 120 + n * 5, attacker, intranet, 43000 + n, 80, req, ok_response())

    pkts.sort(key=lambda p: float(p.time))
    return pkts


def main(argv):
    if len(argv) != 2:
        print("사용법: gen_demo.py <출력.pcap>", file=sys.stderr)
        return 2
    pkts = build()
    wrpcap(argv[1], pkts)
    print(f"{len(pkts)}개 패킷 기록: {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
