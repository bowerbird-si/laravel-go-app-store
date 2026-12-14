# Troubleshooting

Diagnose common JWS, certificate chain, clock, identity, and webhook middleware errors returned by `laravel-go-app-store`.

## `appstore.ErrUntrustedRoot`

- The `x5c[2]` root certificate does not match Apple Root CA - G3 (or your configured test root).
- Confirm you did not receive an Xcode StoreKit local test JWS (Xcode signs with a local certificate, not Apple Root CA - G3).
- In tests using synthetic chains, pass `appstore.WithRootCertificatesDER([][]byte{syntheticRootDER})`.

## `appstore.ErrUnsupportedEnvironment` or `appstore.ErrEnvironmentMismatch`

- `ParseEnvironment` accepts only `"Production"` and `"Sandbox"` (case-sensitive). `"Xcode"` is intentionally rejected.
- A Sandbox receipt sent to a Production verifier (or vice versa) returns `ErrEnvironmentMismatch`. Keep separate verifiers or route sandbox traffic to a Sandbox environment.

## `appstore.ErrMissingAppAppleID` or `appstore.ErrAppAppleIDMismatch`

- `EnvironmentProduction` requires `appstore.WithAppAppleID(id)` (or `APP_STORE_APPLE_ID`) with a positive integer matching App Store Connect's numeric App ID.
- On `EnvironmentSandbox`, Apple omits `appAppleId` on some payloads; omit `WithAppAppleID` on Sandbox verifiers unless all payloads you accept carry your Sandbox App Apple ID.

## `appstore.ErrInvalidCertificateChain`

- Check that the server's UTC clock is synchronized via NTP. Certificate validity is checked against `[NotBefore, NotAfter]` inclusive at the current UTC timestamp (or the timestamp passed to `*At`).
- In tests with fixed synthetic certificates, pass a timestamp inside the certificates' validity window using `VerifyTransactionAt` / `VerifyNotificationAt` or `VerifyNotification.WithClock`.
- Also verify that leaf and intermediate certificates carry valid signatures (`leaf -> intermediate -> root`) and either no EKU extension or `id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`).

## `appstore.ErrInvalidCertificateProfile`

- Leaf certificates must be X.509 v3, non-CA, have an uncompressed 65-byte ECDSA P-256 public key, include Apple marker OID `1.2.840.113635.100.6.11.1`, and (when `KeyUsage` is present) allow `KeyUsageDigitalSignature`.
- Intermediate certificates must be X.509 v3, `IsCA == true`, include Apple marker OID `1.2.840.113635.100.6.2.1`, and (when `KeyUsage` is present) allow `KeyUsageCertSign`.

## `appstore.ErrInvalidSignature`

- Ensure the JWS uses `ES256` with a raw 64-byte IEEE P1363 `(r || s)` signature encoded as unpadded base64url. ASN.1 DER-encoded ECDSA signatures are rejected per RFC 7515.

## Webhook returns `400`, `401`, `413`, or `500`

- **`400 Bad Request`:** Request body was not a valid JSON object with a single non-empty `"signedPayload"` string, carried HTTP trailers (`Trailer` header or `r.Trailer`), or failed while reading.
- **`401 Unauthorized`:** Outer or nested JWS verification failed (signature, `x5c` chain, environment, bundle ID, `appAppleId`, or payload structure). Verify `APP_STORE_ENVIRONMENT`, `APP_STORE_BUNDLE_ID`, and `APP_STORE_APPLE_ID`.
- **`413 Payload Too Large`:** Request body exceeded `MaxBodyBytes` (default 64 KiB) or a compact JWS exceeded `MaxJWSBytes` (default 64 KiB). Raise `APP_STORE_MAX_BODY_BYTES` / `APP_STORE_MAX_JWS_BYTES` (and Laravel's `Limits.Body` if above 2 MiB) if your payloads require more room.
- **`500 Internal Server Error`:** `laravelappstore.Package` was not installed or booted without credentials outside production, `NewVerifyNotification(nil)` or a non-positive `MaxBodyBytes` was supplied, or the host clock returned a negative Unix timestamp.
