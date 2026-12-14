# ADR 0001: Stdlib X.509/ES256 Verification and `laravelappstore` Middleware

## Status

Accepted

## Context

StoreKit 2 JWS payloads and App Store Server Notifications V2 carry a three-certificate `x5c` chain anchored to Apple Root CA - G3 and a raw 64-byte IEEE P1363 ES256 signature. Go's standard library provides `crypto/x509`, `crypto/ecdsa`, `crypto/sha256`, `encoding/asn1`, `encoding/base64`, `encoding/json`, and `embed`, allowing the entire cryptographic verifier to be implemented with zero third-party dependencies.

## Decision

1. **Keep the root `appstore` package 100% Go standard library.** Embed `certs/AppleRootCA-G3.cer` (byte-identical to Apple's published root, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`), enforce strict single-object ASN.1 DER parsing, X.509 v3 profile and Apple OID checks, explicit one-intermediate chain validation (`leaf -> intermediate -> pinned root`), EKU checks (absent or `id-kp-codeSigning`, rejecting empty or unrelated EKU extensions), and 64-byte IEEE P1363 ES256 verification before decoding any payload JSON.
2. **Isolate Laravel for Go 0.3 integration in `laravelappstore`.** Keep the core free of `go.laravel.com` (clean on `GOARCH=386`), and provide standard `http.Handler` middleware compatible with `go.laravel.com` routers plus `laravelappstore.Package` and `Service`.

## Consequences

- Zero external dependencies in the core `appstore` package and zero advisories under `govulncheck`.
- Exact cryptographic and behavioural parity with `laravel-rust-app-store` v0.1.0.
