# 합성 pcap 생성기. scapy는 이 이미지 안에서만 쓴다 (분석 이미지와 분리).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin psoc
WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN pip install --require-hashes --no-deps -r /tmp/requirements.txt
COPY gen_demo.py /app/gen_demo.py
USER psoc
ENTRYPOINT ["python", "/app/gen_demo.py"]
