#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-certs}"
DAYS="${2:-365}"

mkdir -p "$OUT_DIR"

CERT_FILE="$OUT_DIR/server.crt"
KEY_FILE="$OUT_DIR/server.key"
TMP_CFG="$(mktemp)"
trap 'rm -f "$TMP_CFG"' EXIT

cat > "$TMP_CFG" <<'EOF'
[req]
default_bits       = 2048
prompt             = no
default_md         = sha256
x509_extensions    = v3_req
distinguished_name = dn

[dn]
CN = localhost
O  = edge-cache-proxy dev

[v3_req]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = localhost
DNS.2 = edgeproxy
IP.1  = 127.0.0.1
IP.2  = ::1
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$KEY_FILE"
openssl req -new -x509 -sha256 -key "$KEY_FILE" -out "$CERT_FILE" -days "$DAYS" -config "$TMP_CFG"
chmod 600 "$KEY_FILE"

echo "Generated self-signed dev TLS certificate:"
echo "  cert: $CERT_FILE"
echo "  key:  $KEY_FILE"
