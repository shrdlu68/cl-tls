# RFCs

Verbatim plain-text copies of the RFCs cl-tls implements or relies on, from
https://www.rfc-editor.org/rfc/rfcNNNN.txt, for offline reference. They are
not in the repository: run `./fetch.sh` to download them. Where a
newer RFC obsoletes or updates one listed here, both are kept: cl-tls
implements TLS 1.3 (RFC 8446) and TLS 1.2 (RFC 5246 and its extensions).

## TLS 1.2

| RFC | Title | In cl-tls |
|---|---|---|
| [5246](rfc5246.txt) | The Transport Layer Security (TLS) Protocol Version 1.2 | TLS 1.2 (obsoleted by 8446) |
| [5746](rfc5746.txt) | TLS Renegotiation Indication Extension | renegotiation_info, SCSV |
| [6066](rfc6066.txt) | TLS Extensions: Extension Definitions | SNI and other hello extensions |
| [7627](rfc7627.txt) | TLS Session Hash and Extended Master Secret Extension | Not implemented |
| [7366](rfc7366.txt) | Encrypt-then-MAC for TLS and DTLS | Not implemented (issue #2) |
| [5288](rfc5288.txt) | AES Galois Counter Mode (GCM) Cipher Suites for TLS | AES-GCM suites, nonce construction |
| [5289](rfc5289.txt) | TLS Elliptic Curve Cipher Suites with SHA-256/384 and AES GCM | ECDHE suites, SHA-384 PRF |
| [8422](rfc8422.txt) | Elliptic Curve Cryptography (ECC) Cipher Suites for TLS 1.2 and Earlier | ECDHE, ECDSA, supported_groups |
| [4492](rfc4492.txt) | ECC Cipher Suites for TLS | Obsoleted by 8422 |
| [7919](rfc7919.txt) | Negotiated Finite Field Diffie-Hellman Ephemeral Parameters for TLS | Default DHE group (ffdhe2048) |
| [5116](rfc5116.txt) | An Interface and Algorithms for Authenticated Encryption | AEAD |

## Security guidance and deprecations

| RFC | Title | In cl-tls |
|---|---|---|
| [7457](rfc7457.txt) | Summarizing Known Attacks on TLS and DTLS | The checklist the README refers to |
| [9325](rfc9325.txt) | Recommendations for Secure Use of TLS and DTLS | Obsoletes RFC 7525 |
| [9155](rfc9155.txt) | Deprecating MD5 and SHA-1 Signature Hashes in TLS 1.2 and DTLS 1.2 | *signature-algorithms* |
| [7465](rfc7465.txt) | Prohibiting RC4 Cipher Suites | RC4 excluded by default |
| [7568](rfc7568.txt) | Deprecating Secure Sockets Layer Version 3.0 | |
| [8996](rfc8996.txt) | Deprecating TLS 1.0 and TLS 1.1 | |

## TLS 1.3

| RFC | Title | In cl-tls |
|---|---|---|
| [8446](rfc8446.txt) | The Transport Layer Security (TLS) Protocol Version 1.3 | Full handshakes (no PSK or 0-RTT): src/tls/tls13*.lisp |
| [8448](rfc8448.txt) | Example Handshake Traces for TLS 1.3 | Key schedule and record protection tests (tests/tls13.lisp) |
| [5869](rfc5869.txt) | HMAC-based Extract-and-Expand Key Derivation Function (HKDF) | src/tls/tls13-common.lisp; tested with its test case 1 |

## Cryptographic primitives

| RFC | Title | In cl-tls |
|---|---|---|
| [2104](rfc2104.txt) | HMAC: Keyed-Hashing for Message Authentication | Record MAC, PRF |
| [7748](rfc7748.txt) | Elliptic Curves for Security | X25519; test vectors |
| [8017](rfc8017.txt) | PKCS #1: RSA Cryptography Specifications Version 2.2 | RSA encryption and signatures (src/pkcs/pkcs1.lisp) |
| [6979](rfc6979.txt) | Deterministic Usage of DSA and ECDSA | Not used (nonces are random) |
| [2631](rfc2631.txt) | Diffie-Hellman Key Agreement Method | src/DH (not loaded) |

## Keys

| RFC | Title | In cl-tls |
|---|---|---|
| [5208](rfc5208.txt) | PKCS #8: Private-Key Information Syntax Specification Version 1.2 | src/pkcs/pkcs8.lisp (obsoleted by 5958) |
| [5958](rfc5958.txt) | Asymmetric Key Packages | |
| [5915](rfc5915.txt) | Elliptic Curve Private Key Structure | SEC1 "EC PRIVATE KEY" |
| [8018](rfc8018.txt) | PKCS #5: Password-Based Cryptography Specification Version 2.1 | PBES2 for encrypted keys (src/pkcs/pkcs5.lisp) |

## X.509, OCSP, PEM

| RFC | Title | In cl-tls |
|---|---|---|
| [5280](rfc5280.txt) | Internet X.509 PKI Certificate and CRL Profile | Certificate decoding, path validation |
| [6818](rfc6818.txt) | Updates to the Internet X.509 PKI Certificate and CRL Profile | Updates 5280 |
| [3279](rfc3279.txt) | Algorithms and Identifiers for the Internet X.509 PKI | RSA, DSA, DH key and signature encodings |
| [5480](rfc5480.txt) | Elliptic Curve Cryptography Subject Public Key Information | EC public keys |
| [5758](rfc5758.txt) | Internet X.509 PKI: Additional Algorithms and Identifiers for DSA and ECDSA | ECDSA/DSA with SHA-2 OIDs |
| [6960](rfc6960.txt) | X.509 Internet PKI Online Certificate Status Protocol - OCSP | src/x509/ocsp.lisp |
| [5019](rfc5019.txt) | The Lightweight OCSP Profile for High-Volume Environments | |
| [9525](rfc9525.txt) | Service Identity in TLS | Host name checks (obsoletes RFC 6125) |
| [7468](rfc7468.txt) | Textual Encodings of PKIX, PKCS, and CMS Structures | PEM (src/PEM/rfc7468.lisp) |

Not RFCs, but also relevant: ITU-T X.690 (DER encoding rules) and
FIPS 186-4/186-5 (DSA, ECDSA).
