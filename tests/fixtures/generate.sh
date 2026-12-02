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

# key NAME: a new key unless NAME.key exists; KEYALG is rsa (the
# default), p256, p384 or dsa
key() {
  [ -f "$1.key" ] && return
  case "${KEYALG:-rsa}" in
    rsa)  openssl genrsa -out "$1.key" 2048 2>/dev/null ;;
    p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key" ;;
    p384) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key" ;;
    dsa)  openssl genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:2048 \
            -out "$WORK/dsaparam" 2>/dev/null
          openssl genpkey -paramfile "$WORK/dsaparam" -out "$1.key" ;;
  esac
}

# root NAME CN
root() {
  key "$1"
  openssl req -x509 -new -key "$1.key" -out "$1.pem" -days $DAYS -subj "/CN=$2" ${DIGEST:--sha256} \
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

# ECDSA: a P-384 root, a P-256 intermediate it signs with SHA-384, leaves
KEYALG=p384 DIGEST=-sha384 root ec-root "EC Root"
KEYALG=p256 DIGEST=-sha384 issue ec-int "EC Intermediate" ec-root "$CA" "$KUCA" \
  "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid"
KEYALG=p256 issue ec-leaf test.example ec-int "$LEAF" "$SAN"
# A P-256 key signing with SHA-384: the digest is truncated to 256 bits
KEYALG=p256 DIGEST=-sha384 issue ec-leaf-sha384 test.example ec-int "$LEAF" "$SAN"
# Mixed chains: an RSA key under the EC intermediate; EC keys under the RSA root
issue rsa-leaf-under-ec test.example ec-int "$LEAF" "$SAN"
KEYALG=p256 issue server-ecdsa localhost root "$LEAF" "subjectAltName=DNS:localhost,IP:127.0.0.1"
KEYALG=p384 issue client-ecdsa "Test EC Client" root "$LEAF"

# DSA
KEYALG=dsa issue dsa-ca "DSA CA" root "$CA" "$KUCA"
issue leaf-dsa-ca test.example dsa-ca "$LEAF" "$SAN"

# A certificate whose OCSP responder cannot be reached
issue leaf-ocsp test.example int "$LEAF" "$SAN" \
  "authorityInfoAccess=OCSP;URI:http://127.0.0.1:9/"

# DH parameters below the 2048-bit minimum
openssl dhparam -out dh1024.pem 1024 2>/dev/null

# The client's EC key in SEC1 form, after an EC PARAMETERS block
{ openssl ecparam -name secp384r1; openssl ec -in client-ecdsa.key 2>/dev/null; } > "$WORK/key"
mv "$WORK/key" client-ecdsa.key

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

# ec-leaf.pem with a flipped signature bit, and with the signature
# replaced by r = s = 0
python3 - <<'PY'
import base64, re
def read(name):
    lines = open(name).read().strip().splitlines()
    return bytearray(base64.b64decode(''.join(lines[1:-1])))
def write(name, der):
    b64 = base64.b64encode(bytes(der)).decode()
    open(name, 'w').write('-----BEGIN CERTIFICATE-----\n'
                          + '\n'.join(re.findall('.{1,64}', b64))
                          + '\n-----END CERTIFICATE-----\n')
def der_length(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b
def tlv(der, i):
    """(start of contents, end of element) for the element at i"""
    n = der[i + 1]
    if n < 0x80: return i + 2, i + 2 + n
    k = n & 0x7f
    length = int.from_bytes(der[i + 2:i + 2 + k], 'big')
    return i + 2 + k, i + 2 + k + length
der = read('ec-leaf.pem')
bad = bytearray(der); bad[-5] ^= 1
write('ec-leaf-bad-signature.pem', bad)
start, _ = tlv(der, 0)
_, tbs_end = tlv(der, start)
_, alg_end = tlv(der, tbs_end)
zero = bytes([0x03, 0x09, 0x00, 0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00])
body = bytes(der[start:alg_end]) + zero
write('ec-leaf-zero-signature.pem', b'\x30' + der_length(len(body)) + body)
PY

# Only the keys used by the interop tests are kept
for k in *.key; do
  case "$k" in root.key|server.key|client.key|server-ecdsa.key|client-ecdsa.key) ;;
    *) rm -f "$k" ;;
  esac
done
