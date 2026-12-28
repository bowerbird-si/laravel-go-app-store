# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-app-store v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-app-store@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-app-store v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-app-store v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-app-store@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-app-store v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

### Added

- Standard-library root package `appstore` with embedded Apple Root CA - G3 (`certs/AppleRootCA-G3.cer`, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`) and `AppleRootCAG3DER()`.
- `Verifier` (`NewVerifier`, `VerifyTransaction[At]`, `VerifyRenewalInfo[At]`, `VerifyAppTransaction[At]`, `VerifyNotification[At]`) enforcing ES256 64-byte IEEE P1363 signatures, 3-certificate `x5c` chains with Apple marker OIDs, uncompressed P-256 leaf keys, code-signing EKU, inclusive UTC validity bounds, strict RFC 7493 JSON decoding, mutual exclusivity across all five Notifications V2 containers, and nested JWS verification.
- `EntitlementStatus` (including `EntitlementSuperseded` for `isUpgraded == true`), `ProductTierMap`, and `ParseNotificationEnvelope`.
- Laravel for Go 0.3 adapter package `laravelappstore` with `Package` (`New`), `Config` (`APP_STORE_*`), `Service` (`From`, `TryFrom`), and `VerifyNotification` webhook middleware (`web.Middleware` and `WrapHTTP`, `VerifiedNotificationFrom`).
- Guides (`docs/`), threat model (`design/threat-model.md`), and five Go fuzz targets with 30 committed synthetic corpus seeds.
