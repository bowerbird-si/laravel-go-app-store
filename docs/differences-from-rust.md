# Differences from the Rust package

`laravel-go-app-store` mirrors the verification contract and tests of [`bowerbird-si/laravel-rust-app-store`](https://github.com/bowerbird-si/laravel-rust-app-store) v0.1.0 in idiomatic Go. Deliberate differences between the two packages are listed below.

## Cryptographic stack and dependencies

- **Go standard library only in the root package:** `appstore` uses `crypto/ecdsa`, `crypto/x509`, `crypto/sha256`, `encoding/asn1`, `encoding/base64`, and `encoding/json` with zero third-party dependencies. `laravel-rust-app-store` uses `p256`, `rustls-webpki`, `x509-parser`, `base64`, and `serde_json`.
- **Root certificate hash:** Both packages bundle the identical 583-byte Apple Root CA - G3 DER certificate (SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`). In Go, `appstore.AppleRootCAG3DER()` returns a fresh copy on each call so callers cannot mutate the embedded slice.

## API shape and naming

- **Constructor options instead of builders:** `appstore.NewVerifier(env, bundleID, opts...)` uses functional options (`WithAppAppleID`, `WithAdditionalRootDER`, `WithRootCertificatesDER`, `WithMaxJWSBytes`) instead of Rust's `AppStoreVerifierBuilder`.
- **Sentinel errors instead of an enum:** Verification failures return typed sentinel errors (`appstore.ErrInvalidJWS`, `appstore.ErrUntrustedRoot`, `appstore.ErrBundleIDMismatch`, and so on) matched with `errors.Is`, rather than a Rust `AppStoreError` enum.
- **Explicit `*At` timestamp methods:** `VerifyTransactionAt`, `VerifyRenewalInfoAt`, `VerifyAppTransactionAt`, and `VerifyNotificationAt` take a `uint64` UTC Unix timestamp in seconds (mirroring Rust's `verify_*_at`).
- **Pointer optional fields:** Optional JSON fields on `StoreKitTransaction`, `RenewalInfo`, `AppTransaction`, and `ServerNotificationV2Payload` use Go pointers (`*int64`, `*int32`, `*string`, `*bool`) and slices (`[]string`) instead of Rust `Option<T>`.
- **`ProductTierMap` naming:** `NewProductTierMap`, `Insert`, `WithDefaultTier`, `Resolve`, and `ResolveTransaction` mirror Rust's `ProductTierMap` methods, returning `(string, bool)` instead of `Option<&str>`.

## Strict JSON decoding and entitlement handling

- Go's standard `encoding/json` v1 normally matches struct fields case-insensitively, keeps the last value on duplicate keys, replaces invalid UTF-8 and unpaired UTF-16 surrogates with U+FFFD, and converts `null` elements inside `[]string` to `""`.
- To enforce strict RFC 7493 semantics on the security boundary, `appstore` decodes JWS protected headers, notification envelopes, and all verified payloads with `encoding/json/jsontext` and `encoding/json/v2`, rejecting invalid UTF-8, unpaired surrogates, duplicate keys anywhere in the document (including ignored nested objects), case-folded `signedPayload` aliases in envelopes, trailing tokens, non-object payloads, and `null` elements inside string arrays.
- **`EntitlementSuperseded` for `isUpgraded == true`:** `StoreKitTransaction.EntitlementStatus` and `ProductTierMap.ResolveTransaction` treat transactions with `isUpgraded == true` as `EntitlementSuperseded` (falling back to the default tier rather than returning `EntitlementActive` for the old product), whereas `laravel-rust-app-store` v0.1.0 checks only revocation and expiration.

## Laravel adapter (`laravelappstore` vs `laravel` feature)

- **Subpackage instead of Cargo feature:** The Laravel for Go 0.3 adapter lives in `github.com/bowerbird-si/laravel-go-app-store/laravelappstore` so non-Laravel callers do not pull `go.laravel.com` into their dependency graph and `GOARCH=386` builds of the root package stay clean.
- **Laravel package and service container:** In addition to route middleware (`VerifyNotification`), `laravelappstore` provides `Package` (`laravelappstore.New`), `Config` (`APP_STORE_*` environment loading), and `Service` (`From`, `TryFrom`) for Laravel for Go's application container.
- **Standard `net/http` wrapper:** `VerifyNotification.WrapHTTP` adapts the same bounded body reader, trailer check, envelope parser, and verifier for plain `net/http` servers alongside `web.Middleware` (`Handle`).
- **HTTP trailers:** `VerifyNotification` rejects both announced `Trailer` headers and Go-populated `r.Trailer` maps with `400 Bad Request`. Note that Go's `net/http` HTTP/2 server exposes only predeclared trailer fields, and Laravel's request copy may not observe unannounced HTTP/1.1 trailers.
