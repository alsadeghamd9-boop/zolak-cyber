FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    nmap \
    sqlmap \
    whatweb \
    curl \
    ca-certificates \
    dnsutils \
    unzip \
    git \
    perl \
    libwww-perl \
    libnet-ssleay-perl \
    libxml-writer-perl \
    libjson-perl \
    && rm -rf /var/lib/apt/lists/*

# Nuclei (template-based vulnerability scanner)
RUN curl -fsSL -o /tmp/nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip \
    && unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin \
    && chmod +x /usr/local/bin/nuclei \
    && rm -f /tmp/nuclei.zip \
    && git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates \
    && rm -rf /opt/nuclei-templates/.git

# Dalfox (XSS scanner/exploiter)
RUN curl -fsSL https://github.com/hahwul/dalfox/releases/download/v3.4.0/dalfox-v3.4.0-linux-x86_64.tar.gz -o /tmp/dalfox.tar.gz \
    && tar -xzf /tmp/dalfox.tar.gz -C /tmp \
    && mv /tmp/dalfox-v3.4.0-linux-x86_64/dalfox /usr/local/bin/dalfox \
    && chmod +x /usr/local/bin/dalfox \
    && rm -rf /tmp/dalfox*

# XSStrike (XSS fuzzer)
RUN git clone --depth 1 https://github.com/s0md3v/XSStrike /opt/XSStrike \
    && pip3 install --no-cache-dir --break-system-packages -r /opt/XSStrike/requirements.txt \
    && rm -rf /opt/XSStrike/.git

# Commix (command injection exploiter)
RUN git clone --depth 1 https://github.com/commixproject/commix /opt/commix \
    && rm -rf /opt/commix/.git

# Nikto (web server scanner)
RUN git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
    && rm -rf /opt/nikto/.git

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 10000
CMD ["python3", "/app/server.py"]
