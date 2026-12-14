# Cookbook

All recipes below are compile-checked and executed in [`laravelappstore/cookbook_test.go`](../laravelappstore/cookbook_test.go).

## 1. Verify a client-submitted transaction, bind the customer, and resolve a tier

A genuine StoreKit 2 transaction signed for your app can belong to another Apple account. Before granting a tier from a client-submitted JWS, bind the verified transaction to the authenticated customer — compare `tx.AppAccountToken` against the server-side UUID stored for that account (or match `tx.OriginalTransactionID` to an existing server-side purchase-to-account binding) — then map the product ID with `ProductTierMap`:

```go
tiers := appstore.NewProductTierMap().WithDefaultTier("free")
tiers.Insert("com.example.subscription.monthly", "pro")
tiers.Insert("com.example.subscription.yearly", "pro")

tx, err := verifier.VerifyTransaction(signedTransactionJWS)
if err != nil {
	return "", err
}
if authenticatedCustomerToken == "" || tx.AppAccountToken == nil || subtle.ConstantTimeCompare([]byte(*tx.AppAccountToken), []byte(authenticatedCustomerToken)) != 1 {
	return "", ErrAccountMismatch
}

tier, _ := tiers.ResolveTransaction(tx, time.Now().UTC().UnixMilli())
```

`ResolveTransaction` returns the default tier (`"free"`, or `("", false)` if no default tier is set) whenever `tx.EntitlementStatus(nowMs)` is `appstore.EntitlementExpired`, `appstore.EntitlementRevoked`, or `appstore.EntitlementSuperseded` (`isUpgraded == true`). Revocation takes precedence over upgrade supersession, which takes precedence over expiration; for upgraded subscriptions, resolve the replacement transaction to determine the customer's current tier.

## 2. Mount the Laravel for Go webhook middleware with an explicit verifier

If your application serves multiple iOS apps from separate routes, bind each route to its own `*appstore.Verifier` with `laravelappstore.NewVerifyNotification`:

```go
route.Post("/webhooks/app-store/reader", handleNotification).
	Middleware(laravelappstore.NewVerifyNotification(readerVerifier).WithMaxBodyBytes(128 * 1024))
```

On success, `VerifyNotification`:

- attaches `*appstore.VerifiedNotification` to the request context (read it with `laravelappstore.VerifiedNotificationFrom(r)`)
- restores `r.Body`, `r.ContentLength`, and `r.GetBody` with the original transport input bytes for archiving or debugging — business logic should always consume the authenticated notification from `VerifiedNotificationFrom(r)` rather than re-decoding `r.Body`

On failure, the middleware responds before the handler runs:

| Status | Cause |
| --- | --- |
| `413 Payload Too Large` | Request body exceeds `MaxBodyBytes`, or a compact JWS exceeds `MaxJWSBytes`. |
| `400 Bad Request` | Body read error, HTTP trailers present, or invalid `{"signedPayload":"..."}` JSON envelope. |
| `401 Unauthorized` | Signature, `x5c` certificate chain, environment, bundle ID, `appAppleId`, or payload validation failed. |
| `500 Internal Server Error` | Unconfigured or invalid middleware/service, or host clock before Unix epoch. |

## 3. Use `VerifyNotification` with standard `net/http`

Applications outside Laravel for Go can wrap any `http.Handler` with `WrapHTTP`:

```go
mux := http.NewServeMux()
mw := laravelappstore.NewVerifyNotification(verifier)
mux.Handle("POST /webhooks/app-store", mw.WrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	note, ok := laravelappstore.VerifiedNotificationFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(note.Payload.NotificationUUID))
})))
```

## 4. Deduplicate and handle nested notification payloads

Apple can deliver the same App Store Server Notification V2 more than once, and out of order. Always record `note.Payload.NotificationUUID` and inspect whichever nested payload applies:

```go
func processNotification(note *appstore.VerifiedNotification, nowMs int64) {
	uuid := note.Payload.NotificationUUID
	_ = uuid // Check and store in your idempotency table first.

	if note.Transaction != nil {
		status := note.Transaction.EntitlementStatus(nowMs)
		_ = status // Update subscription state monotonically using SignedDate / TransactionID.
	}
	if note.RenewalInfo != nil {
		_ = note.RenewalInfo.AutoRenewStatus
	}
	if note.AppTransaction != nil {
		_ = note.AppTransaction.OriginalApplicationVersion
	}
}
```

## 5. Test end-to-end with a synthetic `x5c` certificate chain

Generate ephemeral P-384/P-256 test keys and a 3-certificate synthetic chain carrying Apple's marker OIDs (`1.2.840.113635.100.6.11.1` on leaf and `1.2.840.113635.100.6.2.1` on intermediate), then pin the synthetic root with `appstore.WithRootCertificatesDER` and pass a fixed UTC timestamp via `VerifyNotificationAt` or `WithClock`:

```go
verifier, err := appstore.NewVerifier(
	appstore.EnvironmentProduction,
	"com.example.app",
	appstore.WithAppAppleID(123456789),
	appstore.WithRootCertificatesDER([][]byte{syntheticRootDER}),
)
```

Never add synthetic test roots in production configuration.
