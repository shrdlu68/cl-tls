# AGENTS.md

Guidance for coding agents (and people) working in this repository.

## Overview

CL-TLS is a prototype, pure Common Lisp implementation of TLS 1.2 (RFC 5246) plus the supporting standards it needs: ASN.1/DER, X.509 (with OCSP and path validation), PKCS #1/3/5/8, and PEM (RFC 7468). It speaks TLS 1.3 (full handshakes: no PSK resumption or 0-RTT) and TLS 1.2 (RSA, DHE and ECDHE key exchange; RSA, ECDSA and DSA certificates; AES-CBC and AES-GCM), negotiated per `*tls-versions*`. Ironclad is the crypto backend.

It was started as the basis of a network TLS fuzzer, and that is the direction of current work. Nobody uses it as a production TLS stack. The only Quicklisp dependents (latter-day-paypal, lisp-pay) use `cl-tls::parse-pem`, `x509-decode`, the internal `x509v3-certificate` → `tbs-certificate` → `subject-pki` slots, and `rsassa-pkcs1.5-verify`: keep those stable.

The library only runs a TLS tunnel over an existing octet stream. It does not provide sockets, threads, gray streams, an event loop or compression. The one exception is outbound connections, such as reaching OCSP responders: users must specialize `request-stream-to-address` (`src/tls/transport.lisp`).

## Building and testing

With SBCL and Quicklisp, from the repository root, load the system or run the tests:

```sh
sbcl --non-interactive --load ~/quicklisp/setup.lisp \
  --eval '(push (uiop:getcwd) asdf:*central-registry*)' \
  --eval '(ql:quickload :cl-tls/tests)' \
  --eval '(asdf:test-system :cl-tls)'
```

To run one suite or test, replace the last line with `--eval '(fiveam:run! :x509)'` (suites: `:crypto`, `:record-layer`, `:handshake`, `:x509`, `:tls13`, `:interop`) or a test name such as `'cl-tls/tests::cross-signed-roots`.

The tests (`tests/`, FiveAM, system `cl-tls/tests` in `cl-tls.asd`) are mostly offline; `:tls13` checks the key schedule and record protection byte for byte against the RFC 8448 example handshake. The `:interop` suite runs cl-tls in-process against `openssl s_server`/`s_client` subprocesses on random localhost ports at OpenSSL's default settings, and skips itself without the `openssl` command. It takes a few minutes; the rest take seconds.

Certificates and keys in `tests/fixtures/` are a committed test PKI made by `tests/fixtures/generate.sh` (OpenSSL 3.4+), valid until about 2048. Rerun the script to add a case; each certificate's purpose is commented there.

## Architecture

`cl-tls.asd` is `:serial t`, so **the order of files in the .asd is the load order**. Everything is in one package, `:cl-tls` (nickname `:tls`). Exports are listed by hand in `src/package.lisp`. `src/DH/diffie-hellman.lisp` is **not** in the .asd and does not load.

Layering, bottom to top:

- `utils.lisp`: octet/integer conversion, `timing-independent-compare` (use it for MAC/secret comparisons), `with-specification-map` (decodes fixed-layout byte structures: a field spec `(name n)` is fixed-length, `(name (min max))` is length-prefixed; easy to get wrong), DNS wildcard matching.
- `ASN.1/asn.1.lisp`: DER parse/serialize. Parsed values are `(type . value)` conses.
- `ecc/ecdsa.lisp`: ECDSA sign/verify over Ironclad with DER signatures. Ironclad's EC code is compiled with safety 0 and checks little, so validate lengths, points and ranges before calling it (see `make-ecdsa-public-key`, `ecdsa-verify`).
- `pkcs/`: RSA primitives and PKCS#1 v1.5 signatures (pkcs1; `rsassa-pkcs1.5-verify` compares the whole expected encoding; signatures are padded to the modulus length), DH with the RFC 7919 default group and peer-value checks (pkcs3), PBES2 (pkcs5), private keys including EC (pkcs8).
- `x509/`: certificate decoding (`x509-decode`), extensions, OCSP, and `validate` (path building from the peer's certificate to any trust anchor, CA and path length checks, then OCSP for each link under `*revocation-checking*`). `verify-signed-data-with-key` is the one signature check for certificates and OCSP responses.
- `PEM/rfc7468.lisp`: PEM decoding.
- `tls/`:
  - `ciphersuites.lisp`: suite constants and group lists (`+ecdhe-key-exchange-suites+`, `+gcm-mode-ciphers+`, `+sha384-prf-suites+`, …). `parse-cipher-suite` in `tls.lisp` derives a suite's parameters from its membership in these lists, so a new suite must be added to every relevant list. `+preferred-suites+` sets the offer order.
  - `crypto.lisp`: the PRF, `gen-key-material`, the `cipher-state` struct, ECDH helpers, and signature algorithm selection/verification for handshake messages.
  - `extensions.lisp`: hello extension encoding and parsing (`parse-hello-extensions`, renegotiation_info, signature_algorithms, supported_groups).
  - `tls13-common.lisp` (before `tls.lisp`): TLS 1.3 constants, cipher suites, HKDF and the key schedule, ClientHello extensions.
  - `tls.lisp`: the `session` classes, the record layer, the TLS 1.2 handshake state machine, and the public API at the bottom. The 1.2 ClientHello/ServerHello handlers detect TLS 1.3 (supported_versions) and hand over to `tls13.lisp`; `initiate-connection` then calls `tls13-client-handshake` / `tls13-server-handshake`.
  - `tls13.lisp` (after `tls.lisp`): TLS 1.3 record protection (`:tls13` cipher states), both handshake flows, HelloRetryRequest, CertificateVerify, KeyUpdate and NewSessionTicket. Received 1.3 handshake messages are read with `read-handshake-13` and added to the transcript explicitly (`tls13-add-to-transcript`) after checks that need the transcript before them; sent ones are added by `send`. Handshake messages are generic functions specialized with `eql` on keywords: `send-handshake` / `handle-handshake`. `initiate-connection` drives each role's flights.

Record protection uses separate connection states (`read-state`, `write-state` and their `pending-` versions, each a `cipher-state`). `gen-key-material` fills the pending states, and they take effect only at ChangeCipherSpec: `send-change-cipher-spec` for writing, `get-change-cipher-spec` for reading. The session's own cipher slots (`encryption-algorithm`, `mac-key-length`, …) describe the suite being negotiated, not the one protecting records.

Peer misbehavior should surface as a `tls::exception` with an `:alert` keyword (sent to the peer), never as a Lisp type error: the fuzzing goal depends on it. The record-layer tests check this for corrupted records.

## Notes

- Insecure suites (`:anon`, `:null`, `:rc4`, `:3des`) are excluded by default and only offered via `:include-ciphers`.
- `rfc/` holds verbatim copies of the relevant RFCs, indexed in `rfc/README.md`; they are gitignored, so run `rfc/fetch.sh` if they are missing. Check behavior against them rather than from memory.
- The README holds the only API documentation. Update it when public behavior changes.
- `*debug-stream*` (top of `tls.lisp`) receives debug output; some code still prints to `*standard-output*`.
- Session state is per session, so separate sessions can run in separate threads; one session must not be used from two threads at once. Listener configuration (`initialize-listener`) is global.
- Ironclad 0.58 API quirks: `make-signature :dsa` needs `:n-bits`; RSA `decrypt-message` needs `:n-bits` to keep leading zero octets.
- `asn-serialize` writes DER; `parse-der` is lenient (integers are read as unsigned).
