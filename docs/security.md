# Security

`laravel-go-app-store` is a security-sensitive package (`security_sensitive = true`). Its full threat model lives in [`design/threat-model.md`](../design/threat-model.md).

## Trust anchor

- The package embeds Apple's public **Apple Root CA - G3** certificate (`certs/AppleRootCA-G3.cer`, 583 bytes DER, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`).
- `appstore.AppleRootCAG3DER()` returns a fresh copy on each call so callers cannot mutate the embedded certificate.
- Every JWS `x5c[2]` certificate must match a pinned root byte for byte. Do not call `WithRootCertificatesDER` or `WithAdditionalRootDER` with test roots in production.

## Cryptographic and structural verification

Every call to `VerifyTransaction`, `VerifyRenewalInfo`, `VerifyAppTransaction`, and `VerifyNotification` (and their `*At` siblings) enforces the following checks before decoding any JSON payload:

1. **Compact JWS limits and shape:** Inclusive byte limit (`DefaultMaxJWSBytes = 64 KiB`, configurable 1 byte to 1 MiB), URL-safe base64url + `.` alphabet only, exact three non-empty segments, no unverified decode path.
2. **Strict protected header:** Exact-case JSON object parser rejecting duplicate keys and trailing data; `alg` must be `"ES256"`; `crit` and `b64` header parameters are rejected; `x5c` must contain exactly three non-null standard-base64 DER strings (no whitespace or URL-safe base64, max 16 KiB per certificate, single ASN.1 DER object with zero trailing bytes).
3. **Certificate chain and profile:**
   - X.509 v3 on leaf, intermediate, and root.
   - Unique Apple leaf marker OID `1.2.840.113635.100.6.11.1` on `x5c[0]` and unique Apple intermediate marker OID `1.2.840.113635.100.6.2.1` on `x5c[1]`.
   - `IsCA == false` on leaf; `BasicConstraintsValid && IsCA` on intermediate and pinned root; `KeyUsageDigitalSignature` on leaf (when present) and `KeyUsageCertSign` on intermediate and root (when present).
   - Uncompressed 65-byte ECDSA P-256 leaf public key (`0x04 || x || y`, zero unused bits).
   - Extended Key Usage on leaf and intermediate must be absent or include `id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`); empty or unrelated EKU extensions are rejected.
   - Inclusive UTC validity `[NotBefore, NotAfter]` on all three certificates against the host UTC clock (or caller-supplied `*At` timestamp). Unverified payload `signedDate` is never used as the clock.
   - Explicit `leaf -> intermediate -> pinned root` signature verification plus `crypto/x509` path validation requiring an exact 3-certificate chain (preventing intermediate bypass).
4. **ES256 signature:** Strict raw URL-safe base64 decoding of an exact 64-byte IEEE P1363 `(r || s)` signature verified over `header_b64 + "." + payload_b64` (ASN.1 DER signatures are rejected).
5. **Identity and nested JWS enforcement:** Strict exact-case, duplicate-key-rejecting payload decoding enforcing `bundleId`, `environment` (`Production` or `Sandbox` only; `"Xcode"` rejected), `appAppleId` (mandatory for `Production`, checked when configured for `Sandbox`), mutual exclusivity across all five V2 notification containers, and verification of nested `signedTransactionInfo`, `signedRenewalInfo`, and `signedAppTransactionInfo` at the same timestamp.

## Webhook middleware hardening

- **Bounded streaming reads:** `laravelappstore.VerifyNotification` reads incoming request bodies incrementally up to `MaxBodyBytes` (default 64 KiB) without overflow, caps consecutive zero-byte reads at 100, rejects `Trailer` headers and Go-populated `r.Trailer` maps (`400 Bad Request`), and returns `413 Payload Too Large` before downstream handlers run.
- **Generic error responses:** Rejected webhooks return short static plain-text messages (`400`, `401`, `413`, `500`) without echoing internal cryptographic or parser error text.
- **Laravel middleware ordering:** Mount `VerifyNotification` on `Routes.Bare` or `Routes.API` so CSRF middleware does not reject Apple's POST requests. If your global stack includes `go.laravel.com/middleware.SpoofMethods`, keep webhook endpoints outside method spoofing. If you raise `MaxBodyBytes` above Laravel's 2 MiB `web.Limits.Body` default, raise the route's matching `Limits.Body`.
- **Safe formatting:** `appstore.Verifier`, `laravelappstore.Config`, `laravelappstore.Service`, and `laravelappstore.VerifyNotification` implement value-receiver `String`, `GoString`, `Format`, `LogValue`, `MarshalText`, and `MarshalJSON` methods that omit raw certificate DER bytes and internal error strings. Verified transaction and notification structs contain business identifiers and raw JSON values; log only the specific fields you need.

## Offline revocation and application duties

- **No OCSP or CRL network calls:** Verification runs offline against the embedded root and current UTC clock. Online revocation checks are out of scope for v0.1.0.
- **Keep host clocks accurate:** Run NTP on servers verifying JWS chains.
- **Deduplicate and order state:** Record `VerifiedNotification.Payload.NotificationUUID` for idempotency and apply transaction updates monotonically by `SignedDate` / `TransactionID`.
- **Check entitlement status:** A valid signature proves Apple signed the record; always check `StoreKitTransaction.EntitlementStatus(nowMs)` or `ProductTierMap.ResolveTransaction` for expiry and revocation before granting access.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub's private vulnerability reporting on `bowerbird-si/laravel-go-app-store`, as described in [`SECURITY.md`](../SECURITY.md).
