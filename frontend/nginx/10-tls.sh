#!/bin/sh
# Use operator-supplied certificates from /certs (tls.crt + tls.key) if present;
# otherwise generate a self-signed certificate for local use.
set -eu
mkdir -p /tmp/certs /tmp/nginx
if [ -f /certs/tls.crt ] && [ -f /certs/tls.key ]; then
  cp /certs/tls.crt /certs/tls.key /tmp/certs/
  echo "tls: using certificates from /certs"
elif [ ! -f /tmp/certs/tls.crt ]; then
  openssl req -x509 -nodes -newkey rsa:3072 -days 365 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout /tmp/certs/tls.key -out /tmp/certs/tls.crt >/dev/null 2>&1
  echo "tls: generated a self-signed certificate (replace via /certs for real deployments)"
fi
chmod 0600 /tmp/certs/tls.key
