#!/usr/bin/env bash
# Live PQ TLS 1.3 Handshake Benchmark Harness using OpenSSL 3.5+ (Native ML-DSA / SLH-DSA)
# Replaces legacy/handshake_time/pq_sig_eval_scripts/server_pq_* + loop_s_client.
#
# Usage:
#   ./scripts/run_openssl35_tls_bench.sh <root_alg> <ica_alg> <leaf_alg> [iterations] [port]
# Example (Mixed ML-DSA-87 Root -> ML-DSA-65 ICA -> ML-DSA-44 Leaf):
#   ./scripts/run_openssl35_tls_bench.sh mldsa87 mldsa65 mldsa44 100 12121
# Example (Homogeneous SLH-DSA-SHA2-128f):
#   ./scripts/run_openssl35_tls_bench.sh SLH-DSA-SHA2-128f SLH-DSA-SHA2-128f SLH-DSA-SHA2-128f 50 12121

set -euo pipefail

ROOT_ALG="${1:-mldsa87}"
ICA_ALG="${2:-mldsa65}"
LEAF_ALG="${3:-mldsa44}"
ITERS="${4:-100}"
PORT="${5:-12121}"

OUT_DIR="results/live_openssl35_${ROOT_ALG}_${ICA_ALG}_${LEAF_ALG}"
mkdir -p "${OUT_DIR}"

echo "[1/4] Generating mixed/homogeneous X.509 chain (${ROOT_ALG} -> ${ICA_ALG} -> ${LEAF_ALG})..."
openssl req -x509 -new -newkey "${ROOT_ALG}" -nodes \
  -keyout "${OUT_DIR}/RootCA.key" -out "${OUT_DIR}/RootCA.crt" \
  -subj "/CN=PQ-Eval Root CA (${ROOT_ALG})" -days 365

openssl req -new -newkey "${ICA_ALG}" -nodes \
  -keyout "${OUT_DIR}/ICA1.key" -out "${OUT_DIR}/ICA1.csr" \
  -subj "/CN=PQ-Eval ICA1 (${ICA_ALG})"

openssl x509 -req -in "${OUT_DIR}/ICA1.csr" \
  -CA "${OUT_DIR}/RootCA.crt" -CAkey "${OUT_DIR}/RootCA.key" -CAcreateserial \
  -out "${OUT_DIR}/ICA1.crt" -days 365 \
  -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")

openssl req -new -newkey "${LEAF_ALG}" -nodes \
  -keyout "${OUT_DIR}/Server.key" -out "${OUT_DIR}/Server.csr" \
  -subj "/CN=localhost"

openssl x509 -req -in "${OUT_DIR}/Server.csr" \
  -CA "${OUT_DIR}/ICA1.crt" -CAkey "${OUT_DIR}/ICA1.key" -CAcreateserial \
  -out "${OUT_DIR}/Server.crt" -days 365 \
  -extfile <(printf "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n")

cat "${OUT_DIR}/Server.crt" "${OUT_DIR}/ICA1.crt" > "${OUT_DIR}/chain.pem"

echo "[2/4] Starting OpenSSL 3.5 TLS 1.3 s_server on port ${PORT}..."
openssl s_server -cert "${OUT_DIR}/chain.pem" -key "${OUT_DIR}/Server.key" \
  -tls1_3 -accept "${PORT}" -www > "${OUT_DIR}/server.log" 2>&1 &
SERVER_PID=$!
trap 'kill ${SERVER_PID} 2>/dev/null || true' EXIT
sleep 1

echo "[3/4] Running ${ITERS} live TLS 1.3 handshakes..."
START_NS=$(date +%s%N)
for ((i=1; i<=ITERS; i++)); do
  printf "Q\n" | openssl s_client -CAfile "${OUT_DIR}/RootCA.crt" \
    -connect "127.0.0.1:${PORT}" -tls1_3 >/dev/null 2>&1
done
END_NS=$(date +%s%N)

ELAPSED_MS=$(( (END_NS - START_NS) / 1000000 ))
AVG_MS=$(awk "BEGIN {printf \"%.2f\", ${ELAPSED_MS}/${ITERS}}")
echo "[4/4] Completed ${ITERS} PQ TLS 1.3 handshakes in ${ELAPSED_MS} ms (avg ${AVG_MS} ms/handshake)."
