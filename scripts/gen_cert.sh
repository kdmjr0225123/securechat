#!/usr/bin/env bash
# Generate the server's self-signed TLS certificate (valid for localhost and
# 127.0.0.1). Clients pin certs/server.crt; the private key never leaves this
# machine (certs/*.key is git-ignored).
#
#   scripts/gen_cert.sh [OUT_DIR]     (default: certs)
set -euo pipefail
OUT=${1:-certs}
mkdir -p "$OUT"
if [[ -f "$OUT/server.key" && -f "$OUT/server.crt" ]]; then
  echo "certificate already exists in $OUT/"; exit 0
fi
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
  -keyout "$OUT/server.key" -out "$OUT/server.crt" \
  -subj "/CN=localhost/O=SecureChat" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
chmod 600 "$OUT/server.key"
chmod 644 "$OUT/server.crt"
echo "wrote $OUT/server.crt (public, pin this in clients) and $OUT/server.key (private, mode 600)"
