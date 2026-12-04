#!/usr/bin/env bash
# 해시 고정 lock 파일을 컨테이너 안에서 생성한다. 호스트에는 아무것도 설치하지 않는다.
set -euo pipefail
cd "$(dirname "$0")/.."

[ "$(docker info --format '{{.Name}}')" = "docker-desktop" ] || { echo "엔진이 docker-desktop이 아니다. 중단." >&2; exit 1; }

docker run --rm -v "$PWD/backend/requirements:/req" -w /req -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e PIP_ROOT_USER_ACTION=ignore python:3.12-slim sh -c '
    pip install --quiet --user pip-tools &&
    export PATH="$HOME/.local/bin:$PATH" &&
    pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras -o base.txt base.in &&
    pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras -o dev.txt dev.in'
docker run --rm -v "$PWD/tools/pcapgen:/req" -w /req -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e PIP_ROOT_USER_ACTION=ignore python:3.12-slim sh -c '
    pip install --quiet --user pip-tools &&
    export PATH="$HOME/.local/bin:$PATH" &&
    pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras -o requirements.txt requirements.in'
echo "lock 파일 생성 완료: backend/requirements/{base,dev}.txt, tools/pcapgen/requirements.txt"
