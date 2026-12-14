# Getting started

## Install

```sh
go get github.com/bowerbird-si/laravel-go-app-store
```

The root package (`appstore`) uses only the Go standard library (`crypto/ecdsa`, `crypto/x509`, `crypto/sha256`, `encoding/asn1`, `encoding/base64`, `encoding/json`) and bundles Apple Root CA - G3 (`certs/AppleRootCA-G3.cer`, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`).

The Laravel for Go 0.3 adapter lives in the subpackage `github.com/bowerbird-si/laravel-go-app-store/laravelappstore`.

## Construct a verifier

Create one `appstore.Verifier` per application and environment, and reuse it across requests. `Verifier` is immutable and safe for concurrent use.

```go
verifier, err := appstore.NewVerifier(
	appstore.EnvironmentProduction,
	"com.example.app",
	appstore.WithAppAppleID(123456789),
)
if err != nil {
	return err
}
```

- `appstore.EnvironmentProduction` requires `appstore.WithAppAppleID(id)` with a positive numeric App Store application ID.
- `appstore.EnvironmentSandbox` makes `WithAppAppleID` optional; when provided, payloads must match it.
- The Xcode local testing environment (`"Xcode"`) is intentionally rejected.

## Verify a StoreKit 2 JWS

```go
tx, err := verifier.VerifyTransaction(signedTransactionJWS)
if err != nil {
	return err
}

status := tx.EntitlementStatus(time.Now().UTC().UnixMilli())
```

The verifier also decodes:

- `verifier.VerifyRenewalInfo(signedRenewalJWS)` -> `appstore.RenewalInfo`
- `verifier.VerifyAppTransaction(signedAppTxJWS)` -> `appstore.AppTransaction`
- `verifier.VerifyNotification(signedPayloadJWS)` -> `appstore.VerifiedNotification` (including nested `Transaction`, `RenewalInfo`, and `AppTransaction` when present)

Each method has an `*At(jws, unixSecs)` sibling that accepts an explicit UTC Unix timestamp in seconds for deterministic tests.

## Wire into Laravel for Go 0.3

Register `laravelappstore.New()` in `laravel.Options.Packages` and mount `laravelappstore.VerifyFromApp()` on a route under `Routes.Bare` or `Routes.API` (so CSRF middleware does not reject Apple's signed POST requests):

```go
app, err := laravel.New(laravel.Options{
	Packages: []laravel.Package{laravelappstore.New()},
	Routes: laravel.Routes{
		Bare: func(route *routing.Router, _ *config.Config) {
			route.Post("/webhooks/app-store", handleAppStoreNotification).
				Middleware(laravelappstore.VerifyFromApp())
		},
	},
})
```

Inside the handler, read the authenticated payload from the request:

```go
func handleAppStoreNotification(r *web.Request) *web.Response {
	note, ok := laravelappstore.VerifiedNotificationFrom(r)
	if !ok {
		return web.Abort(http.StatusUnauthorized)
	}
	// Deduplicate by note.Payload.NotificationUUID before updating state.
	return web.Text(note.Payload.NotificationUUID)
}
```

## Environment variables

`laravelappstore.New()` reads these variables before applying any Go configure callbacks:

| Variable | Default | Notes |
| --- | --- | --- |
| `APP_STORE_ENVIRONMENT` | `Production` | Must be `Production` or `Sandbox` (case-sensitive). |
| `APP_STORE_BUNDLE_ID` | *(none)* | Required in production; outside production, missing credentials boot a disabled service that fails closed on verification. |
| `APP_STORE_APPLE_ID` | *(none)* | Positive integer. Required when `APP_STORE_ENVIRONMENT=Production`. |
| `APP_STORE_MAX_JWS_BYTES` | `65536` | Inclusive per-JWS byte limit, `1` to `1048576` (1 MiB). |
| `APP_STORE_MAX_BODY_BYTES` | `65536` | Inclusive HTTP request body cap for `VerifyNotification`. |

To access the shared `*appstore.Verifier` directly in controllers or jobs:

```go
verifier, err := laravelappstore.From(ctx).Verifier()
```

Next: [Cookbook](cookbook.md) or [Security](security.md).
