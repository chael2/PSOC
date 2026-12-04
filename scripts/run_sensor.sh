#!/usr/bin/env bash
# 합성 pcap 생성 → Suricata 오프라인 실행 → data/eve/eve.json 생성.
# 매번 data/ 아래 생성물(pcap, eve 출력)만 지우고 다시 만든다. 그 밖의 파일은 건드리지 않는다.
set -euo pipefail
cd "$(dirname "$0")/.."

[ "$(docker info --format '{{.Name}}')" = "docker-desktop" ] || { echo "엔진이 docker-desktop이 아니다. 중단." >&2; exit 1; }

mkdir -p data/pcap data/eve
rm -f data/pcap/demo.pcap data/eve/eve.json data/eve/suricata.log data/eve/stats.log

docker compose --profile demo run --rm pcapgen
docker compose --profile demo run --rm suricata

echo "--- eve.json 이벤트 유형별 개수"
grep -o '"event_type":"[a-z_]*"' data/eve/eve.json | sort | uniq -c
