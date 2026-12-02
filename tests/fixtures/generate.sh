#!/bin/sh
# Regenerate the test PKI. Requires OpenSSL 3.4 or later (-not_before).
# These keys are for tests only. Certificates are valid until about 2048,
# except expired-ca.pem.
set -e
cd "$(dirname "$0")"
rm -f -- *.pem *.key
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
DAYS=8000

CA="basicConstraints=critical,CA:TRUE"
KUCA="keyUsage=critical,keyCertSign,cRLSign"
LEAF="basicConstraints=CA:FALSE"
SAN="subjectAltName=DNS:test.example"

key() { [ -f "$1.key" ] || openssl genrsa -out "$1.key" 2048 2>/dev/null; }

# root NAME CN
root() {
  key "$1"
  openssl req -x509 -new -key "$1.key" -out "$1.pem" -days $DAYS -subj "/CN=$2" \
    -addext "$CA" -addext "$KUCA" -addext "subjectKeyIdentifier=hash"
}

# issue NAME CN ISSUER [extension...]; DIGEST, VALIDITY and KEY (the name
# of an existing key to certify instead of a new one) may be set
issue() {
  name=$1 cn=$2 issuer=$3; shift 3
  keyname=${KEY:-$name}
  key "$keyname"
  printf '%s\n' "$@" > "$WORK/ext"
  openssl req -new -key "$keyname.key" -subj "/CN=$cn" -out "$WORK/csr" 2>/dev/null
  openssl x509 -req -in "$WORK/csr" -CA "$issuer.pem" -CAkey "$issuer.key" \
    -CAcreateserial -CAserial "$WORK/serial" -out "$name.pem" \
    ${VALIDITY:--days $DAYS} ${DIGEST:--sha256} -extfile "$WORK/ext" 2>/dev/null
}

root root "Test Root"
issue int "Test Intermediate" root "$CA" "$KUCA" \
  "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid"
issue leaf test.example int "$LEAF" "$SAN" "authorityKeyIdentifier=keyid"

# For interop tests
issue server localhost root "$LEAF" "subjectAltName=DNS:localhost,IP:127.0.0.1"
issue client "Test Client" root "$LEAF"

# A CA:FALSE certificate used to issue another one
issue evil evil.example int "$LEAF" "subjectAltName=DNS:evil.example"
issue victim victim.example evil "$LEAF" "subjectAltName=DNS:victim.example"

# Issuers that are not proper CAs
issue no-basic-constraints "No basicConstraints CA" root "$KUCA"
issue leaf-no-basic-constraints test.example no-basic-constraints "$LEAF" "$SAN"
issue no-key-cert-sign "No keyCertSign CA" root "$CA" "keyUsage=critical,digitalSignature"
issue leaf-no-key-cert-sign test.example no-key-cert-sign "$LEAF" "$SAN"

# Path length
issue pathlen0 "Pathlen 0 CA" root "basicConstraints=critical,CA:TRUE,pathlen:0" "$KUCA"
issue sub-ca "Sub CA" pathlen0 "$CA" "$KUCA"
issue leaf-sub-ca test.example sub-ca "$LEAF" "$SAN"
issue leaf-pathlen0 test.example pathlen0 "$LEAF" "$SAN"

# Weak digest. OpenSSL may refuse SHA-1 signatures without this setting.
printf 'openssl_conf = d\n[d]\nalg_section = a\n[a]\nrh-allow-sha1-signatures = yes\n' > "$WORK/sha1.cnf"
OPENSSL_CONF="$WORK/sha1.cnf" DIGEST=-sha1 issue leaf-sha1 test.example int "$LEAF" "$SAN"

# Expired intermediate
VALIDITY="-not_before 20200101000000Z -not_after 20210101000000Z" \
  issue expired-ca "Expired CA" root "$CA" "$KUCA"
issue leaf-expired-ca test.example expired-ca "$LEAF" "$SAN"

# Cross-signed root: new-root's name and key, issued by old-root
root new-root "New Root"
root old-root "Old Root"
KEY=new-root issue new-root-cross "New Root" old-root "$CA" "$KUCA"
issue int2 "Test Intermediate 2" new-root "$CA" "$KUCA"
issue leaf2 test.example int2 "$LEAF" "$SAN"

# Look-alike issuers: same name as int, different keys
for i in 1 2 3 4 5 6 7 8; do
  issue "lookalike-$i" "Test Intermediate" root "$CA" "$KUCA"
done

# leaf.pem with one bit of its signature flipped
python3 - <<'PY'
import base64, re
lines = open('leaf.pem').read().strip().splitlines()
der = bytearray(base64.b64decode(''.join(lines[1:-1])))
der[-5] ^= 1
b64 = base64.b64encode(bytes(der)).decode()
open('leaf-bad-signature.pem', 'w').write(
    '-----BEGIN CERTIFICATE-----\n' + '\n'.join(re.findall('.{1,64}', b64))
    + '\n-----END CERTIFICATE-----\n')
PY

# The RFC 7919 ffdhe2048 group, for the DHE server tests
openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out ffdhe2048.pem

# Only the keys used by the interop tests are kept
for k in *.key; do
  case "$k" in root.key|server.key|client.key) ;; *) rm -f "$k" ;; esac
done
