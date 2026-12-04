# Modern OpenSSL 3.5 LTS + Python 3.12 + tshark environment for live PQ TLS 1.3 handshakes
# Supports native FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) without legacy forks.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    git \
    perl \
    python3 \
    python3-pip \
    python3-venv \
    tshark \
    && rm -rf /var/lib/apt/lists/*

# Build OpenSSL 3.5 LTS natively (includes ML-KEM, ML-DSA, SLH-DSA out of the box)
WORKDIR /opt
RUN curl -fsSL https://github.com/openssl/openssl/releases/download/openssl-3.5.0/openssl-3.5.0.tar.gz \
    | tar -xz \
    && cd openssl-3.5.0 \
    && ./Configure --prefix=/usr/local/openssl-3.5 --openssldir=/usr/local/openssl-3.5/ssl \
    && make -j"$(nproc)" \
    && make install_sw \
    && echo "/usr/local/openssl-3.5/lib64" > /etc/ld.so.conf.d/openssl-3.5.conf \
    && ldconfig

ENV PATH="/usr/local/openssl-3.5/bin:${PATH}"

WORKDIR /workspace
COPY . /workspace

RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir numpy scipy matplotlib cryptography pytest

ENV PATH="/opt/venv/bin:${PATH}"
CMD ["bash"]
