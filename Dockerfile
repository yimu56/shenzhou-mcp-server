FROM python:3.12-slim

WORKDIR /opt/shenzhou-mcp

# 时区与证书根（平台为自签证书，SZ_VERIFY_TLS=false 时不影响使用）
ENV TZ=Asia/Shanghai \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY server.py ./

# 不以 root 运行：失败时也无法改动容器内系统文件
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin shenzhou \
    && mkdir -p /opt/shenzhou-mcp/data \
    && chown -R shenzhou:shenzhou /opt/shenzhou-mcp
# 凭据库与主密钥落在这里，运行时可挂载卷持久化
VOLUME ["/opt/shenzhou-mcp/data"]
USER shenzhou

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/healthz'%os.getenv('MCP_PORT','8765'),timeout=3)"

CMD ["python", "-u", "server.py"]
