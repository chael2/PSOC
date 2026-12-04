#!/usr/bin/env bash
# 데모 한 줄 실행: 합성 pcap → Suricata → 정규화·저장 → 상관 분석 → CLI 리포트 → 웹 화면.
#   scripts/demo.sh         전체 실행 (data/ 아래 생성물만 새로 만든다)
#   scripts/demo.sh stop    웹 컨테이너 중지
set -euo pipefail
cd "$(dirname "$0")/.."

[ "$(docker info --format '{{.Name}}')" = "docker-desktop" ] || { echo "엔진이 docker-desktop이 아니다. 중단." >&2; exit 1; }

if [ "${1:-}" = "stop" ]; then
  docker compose --profile demo stop web
  exit 0
fi

PSOC="docker compose --profile demo run --rm psoc"
DB=/data/psoc.sqlite3

echo "== 1/5 이미지 빌드"
docker compose --profile demo build pcapgen psoc web

echo "== 2/5 합성 pcap 생성 + Suricata 오프라인 분석"
scripts/run_sensor.sh

echo "== 3/5 정규화·저장"
rm -f data/psoc.sqlite3          # 생성물. 매번 처음부터 다시 만든다
$PSOC ingest --eve /data/eve/eve.json --db "$DB"

echo "== 4/5 상관 분석 + 위협 정보 대조"
$PSOC correlate --db "$DB" --ti /demo/ti/indicators.csv
$PSOC report --db "$DB"

echo "== 5/5 웹 화면 (127.0.0.1 전용)"
docker compose --profile demo up -d --wait web   # healthcheck가 통과할 때까지 대기
echo "열기: http://127.0.0.1:8000/incidents    중지: scripts/demo.sh stop"
