#!/usr/bin/env bash
# Generates the lab PKI: a root CA, one certificate per node signed by it, and a self-signed "rogue" certificate.
set -euo pipefail
cd "$(dirname "$0")"
OUT=pki
NODES="${NODES:-A B C D E F}"
rm -rf "$OUT" && mkdir -p "$OUT" && chmod 700 "$OUT"

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
  -keyout "$OUT/root.key" -out "$OUT/root.pem" \
  -subj "/O=KPI RGR/CN=RGR Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

serial=1000
for n in $NODES; do
  serial=$((serial + 1))
  openssl req -newkey rsa:2048 -nodes -sha256 -keyout "$OUT/node-$n.key" -out "$OUT/node-$n.csr" -subj "/O=KPI RGR/CN=node-$n" 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:node-%s\n' "$n" > "$OUT/ext.cnf"
  openssl x509 -req -in "$OUT/node-$n.csr" -CA "$OUT/root.pem" -CAkey "$OUT/root.key" -set_serial "$serial" \
    -days 90 -sha256 -extfile "$OUT/ext.cnf" -out "$OUT/node-$n.pem" 2>/dev/null
  rm "$OUT/node-$n.csr"
done
rm "$OUT/ext.cnf"

# Not signed by the root CA: used to show that the client rejects it.
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 30 -keyout "$OUT/rogue.key" -out "$OUT/rogue.pem" \
  -subj "/O=KPI RGR/CN=node-F" 2>/dev/null

chmod 600 "$OUT"/*.key
for f in "$OUT"/node-*.pem; do
  printf '%s: %s, serial %s, %s\n' "$(basename "$f")" "$(openssl x509 -in "$f" -noout -subject | sed 's/subject=//')" \
    "$(openssl x509 -in "$f" -noout -serial | cut -d= -f2)" "$(openssl verify -CAfile "$OUT/root.pem" "$f" | cut -d' ' -f2)"
done
echo "rogue.pem: $(openssl verify -CAfile "$OUT/root.pem" "$OUT/rogue.pem" 2>&1 | tail -1)"
