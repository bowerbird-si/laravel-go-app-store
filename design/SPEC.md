# Specification: `laravel-go-app-store`

## Purpose

`laravel-go-app-store` is the Go twin of [`laravel-rust-app-store`](https://github.com/bowerbird-si/laravel-rust-app-store). It cryptographically verifies Apple StoreKit 2 JWS payloads (`StoreKitTransaction`, `RenewalInfo`, `AppTransaction`) and App Store Server Notifications V2 (`VerifiedNotification`) using only the Go standard library in the root `appstore` package, plus a Laravel for Go 0.3 HTTP middleware adapter in `laravelappstore`.

Every verification path validates compact JWS framing, the three-certificate `x5c` X.509 v3 chain against a pinned trust anchor (`AppleRootCAG3DER()` by default), Apple's App Store certificate marker OIDs, certificate constraints, and the raw 64-byte IEEE P1363 ES256 signature before decoding any payload JSON. The module intentionally exposes no unverified JWS decode fallback.

## Scope for v0.1.0

1. **Pinned root trust anchors (`AppleRootCAG3DER`)**
   - Embeds Apple Root CA - G3 (`certs/AppleRootCA-G3.cer`, 583 bytes DER, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`) via `//go:embed`.
   - Callers can append extra DER roots with `WithAdditionalRootDER` or replace the root set with `WithRootCertificatesDER`.
   - Every root is checked for single-object DER (no trailing bytes), X.509 v3, CA basic constraint, size <= 16 KiB, and valid `NotBefore <= NotAfter`.

2. **Cryptographic JWS and `x5c` verifier (`Verifier`)**
   - Validates inclusive compact JWS byte limit (`DefaultMaxJWSBytes = 64 KiB`, configurable from 1 byte to 1 MiB), strict base64url + `.` alphabet, three non-empty segments, strict JSON object protected header (no duplicate keys, exact case-sensitive matching), `alg == "ES256"`, absence of `crit` and `b64`, and `x5c` length 3.
   - Enforces standard base64 decoding for each `x5c` entry (rejecting URL-safe or whitespace characters) and 16 KiB DER cap per certificate with zero trailing ASN.1 bytes.
   - Verifies `x5c[2]` equals a configured pinned root byte-for-byte and that the verification UTC timestamp lies within `[NotBefore, NotAfter]` inclusive.
   - Validates X.509 v3 certificate profiles on `x5c[0]` (leaf) and `x5c[1]` (intermediate): unique Apple leaf marker OID `1.2.840.113635.100.6.11.1`, leaf `BasicConstraints.IsCA == false`, leaf `KeyUsageDigitalSignature` (if KeyUsage present), leaf uncompressed ECDSA P-256 public key (65 bytes `0x04 || x || y`, zero unused bits); unique Apple intermediate marker OID `1.2.840.113635.100.6.2.1`, intermediate `BasicConstraints.IsCA == true`, intermediate `KeyUsageCertSign` (if KeyUsage present).
   - Validates RFC 5280 chain signatures, inclusive validity windows, EKU (absent EKU or `ExtKeyUsageCodeSigning` `1.3.6.1.5.5.7.3.3`, rejecting unrelated or empty EKU extensions on leaf and intermediate), and enforces an exact one-intermediate path (`leaf -> intermediate -> pinned root`) so the intermediate cannot be bypassed.
   - Verifies the exact 64-byte IEEE P1363 `(r || s)` ES256 signature over `header_b64 + "." + payload_b64` with `crypto/ecdsa` + `crypto/sha256` before base64url-decoding or JSON-parsing the payload.
   - Validates authenticated claims with strict unambiguous JSON decoding: `bundleId`, `environment` (`"Production"` or `"Sandbox"`, rejecting `"Xcode"`), and `appAppleId` (required by `NewVerifier` for `Production`, validated when configured).
   - `VerifyNotification` and `VerifyNotificationAt` enforce mutual exclusivity across all five Apple V2 containers (`data`, `summary`, `appData`, `externalPurchaseToken`, `unclaimInfo`), validate identity claims on the present container, and cryptographically verify nested `data.signedTransactionInfo`, `data.signedRenewalInfo`, and `appData.signedAppTransactionInfo` at the same UTC timestamp before returning `VerifiedNotification`.

3. **Caller-configured entitlement mapping (`ProductTierMap`, `EntitlementStatus`)**
   - Maps verified product IDs to caller-defined tier names with optional fallback (`WithDefaultTier`).
   - `StoreKitTransaction.EntitlementStatus(nowMs)` evaluates revocation (`RevocationDate != nil`) before expiry (`ExpiresDate != nil && *ExpiresDate <= nowMs`).
   - `ProductTierMap.ResolveTransaction` returns the fallback tier (or `"", false`) for expired or revoked transactions.

4. **Laravel for Go 0.3 route middleware (`laravelappstore`)**
   - `Middleware` (`VerifyNotification`) reads and bounds the JSON request body incrementally (default 64 KiB via `DefaultMaxBodyBytes`), rejects read errors, parses `{"signedPayload": "..."}` strictly (rejecting missing, empty, non-string, or duplicate `"signedPayload"` fields), verifies outer and nested JWS payloads before invoking the next handler, attaches `*appstore.VerifiedNotification` to the request context (`VerifiedNotificationFrom(ctx)`), and restores the original request body bytes for downstream handlers.
   - `Package` integrates `APP_STORE_*` environment configuration (`APP_STORE_ENVIRONMENT`, `APP_STORE_BUNDLE_ID`, `APP_STORE_APPLE_ID`, `APP_STORE_MAX_JWS_BYTES`, `APP_STORE_MAX_BODY_BYTES`) with `go.laravel.com v0.3.0`.

## Explicit non-goals for v0.1.0

- Online certificate revocation checks (OCSP / CRL fetching). Verification is local and offline at the chosen UTC timestamp.
- Outbound App Store Server API calls or Xcode local StoreKit testing certificates (`"Xcode"` is rejected).
- Persistent notification deduplication (`NotificationUUID`) or database subscription state storage.
- Any unverified JWS decoding API.
