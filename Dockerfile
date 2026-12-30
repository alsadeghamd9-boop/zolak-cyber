FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    nmap \
    sqlmap \
    whatweb \
    nikto \
    curl \
    ca-certificates \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 10000
CMD ["python3", "/app/server.py"]
