# syntax=docker/dockerfile:1
# IPMorph 容器镜像：仅标准库，无 pip 依赖
FROM python:3.12-slim-bookworm

ARG APP_UID=1000
ARG APP_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    IPMORPH_HOST=0.0.0.0 \
    IPMORPH_PORT=8585 \
    IPMORPH_DATA_DIR=/data

# 安装时区数据并创建非 root 运行用户（与数据卷 /data 属主一致）
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid "${APP_GID}" ipmorph \
    && useradd --system --uid "${APP_UID}" --gid ipmorph --home-dir /data --shell /usr/sbin/nologin ipmorph \
    && mkdir -p /app /data \
    && chown -R ipmorph:ipmorph /app /data

WORKDIR /app

# 仅复制运行所需文件（测试、data、.env、.git 等由 .dockerignore 排除）
COPY --chown=ipmorph:ipmorph main.py requirements.txt ./
COPY --chown=ipmorph:ipmorph ipmorph ./ipmorph
COPY --chown=ipmorph:ipmorph plugin_store ./plugin_store
COPY --chown=ipmorph:ipmorph web ./web

USER ipmorph
VOLUME ["/data"]
EXPOSE 8585
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python3", "-c", "import os, sys, urllib.request; port = os.environ.get('IPMORPH_PORT', '8585'); sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:' + port + '/healthz', timeout=3).status == 200 else 1)"]

CMD ["python3", "main.py"]
