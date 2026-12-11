#!/bin/sh
set -e
CERTS_DIR="${CERTS_DIR:-/app/certs}"
mkdir -p "$CERTS_DIR"

cat > "$CERTS_DIR/openssl-san.cnf" << 'EOF'
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
C = GB
O = CloudVault Local Dev
CN = localhost

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "$CERTS_DIR/server.key" \
  -out "$CERTS_DIR/server.crt" \
  -config "$CERTS_DIR/openssl-san.cnf"

echo "Generated TLS certificate in $CERTS_DIR"
