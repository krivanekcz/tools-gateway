FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GATEWAY_CONFIG=/config/gateway.yaml \
    GATEWAY_DATA=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY gateway ./gateway

RUN useradd -r -u 10001 -m gateway && mkdir -p /data /config && chown gateway /data
USER gateway
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)" || exit 1

# Default: streamable HTTP on :8080/mcp. Use `--transport stdio` with `docker run -i` for stdio.
ENTRYPOINT ["python", "-m", "gateway.main"]
