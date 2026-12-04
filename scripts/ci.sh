#!/usr/bin/env bash
# 린트 + 테스트를 컨테이너 안에서 실행한다 (네트워크 없음).
set -euo pipefail
cd "$(dirname "$0")/.."

[ "$(docker info --format '{{.Name}}')" = "docker-desktop" ] || { echo "엔진이 docker-desktop이 아니다. 중단." >&2; exit 1; }

docker compose --profile test run --rm test sh -c \
  'ruff check . && ruff format --check . && pytest'
