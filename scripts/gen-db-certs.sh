#!/usr/bin/env bash
# Generuje prywatne CA i certyfikat serwera bazy (W-23). Wynik trafia do certs/ (ignorowany przez git).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p certs
cd certs
if [ -f server.crt ]; then echo "Certyfikaty już istnieją, pomijam."; exit 0; fi

openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 -subj "/CN=mycoforum-db-ca" -out ca.crt
openssl genrsa -out server.key 2048
openssl req -new -key server.key -subj "/CN=db" -out server.csr
printf 'subjectAltName=DNS:db\n' > san.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -sha256 -extfile san.ext
rm -f server.csr san.ext
chmod 644 ca.crt server.crt
chmod 600 ca.key server.key
echo "Gotowe. Na serwerze wykonaj: sudo chown 999:999 certs/server.key"
