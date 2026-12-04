# 베이스 이미지는 다이제스트로 고정한다 (2026-12-04 pull 기준).
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
FROM ${PYTHON_IMAGE} AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# 비 root 사용자 (UID 1000, 호스트 개발 사용자와 맞춰 bind mount 권한 문제를 피한다)
RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin psoc
WORKDIR /app

# runtime: 실행에 필요한 의존성만
FROM base AS runtime
COPY requirements/base.txt /tmp/requirements.txt
RUN pip install --require-hashes --no-deps -r /tmp/requirements.txt
COPY src /app/src
ENV PYTHONPATH=/app/src
USER psoc

# dev: 테스트 도구 포함
FROM base AS dev
COPY requirements/dev.txt /tmp/requirements.txt
RUN pip install --require-hashes --no-deps -r /tmp/requirements.txt
USER psoc
