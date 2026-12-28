# Security

`laravel-go-app-store` is a security-sensitive package (`security_sensitive = true`). Its full threat model lives in [`design/threat-model.md`](../design/threat-model.md).

## Trust anchor

- The package embeds Apple's public **Apple Root CA - G3** certificate (`certs/AppleRootCA-G3.cer`, 583 bytes DER, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`).
- `appstore.AppleRootCAG3DER()` returns a fresh copy on each call so callers cannot mutate the embedded certificate.
- Every JWS `x5c[2]` certificate must match a pinned root byte for byte. Do not call `WithRootCertificatesDER` or `WithAdditionalRootDER` with test roots in production.

## Cryptographic and structural verification

Every call to `VerifyTransaction`, `VerifyRenewalInfo`, `VerifyAppTransaction`, and `VerifyNotification` (and their `*At` siblings) enforces the following checks before decoding any JSON payload:

1. **Compact JWS limits and shape:** Inclusive byte limit (`DefaultMaxJWSBytes = 64 KiB`, configurable 1 byte to 1 MiB), URL-safe base64url + `.` alphabet only, exact three non-empty segments, no unverified decode path.
2. **Strict protected header:** RFC 7493 JSON object parser (`encoding/json/jsontext`) rejecting invalid UTF-8, unpaired UTF-16 surrogates, Unicode noncharacters (RFC 7493 §2.1, literal or escaped), duplicate keys anywhere in the document (including ignored nested objects), and trailing data; `alg` must be `"ES256"`; `crit` and `b64` header parameters are rejected; `x5c` must contain exactly three non-null standard-base64 DER strings (no whitespace or URL-safe base64, max 16 KiB per certificate, single ASN.1 DER object with zero trailing bytes).
3. **Certificate chain and profile:**
   - X.509 v3 on leaf, intermediate, and root.
   - Unique Apple leaf marker OID `1.2.840.113635.100.6.11.1` on `x5c[0]` and unique Apple intermediate marker OID `1.2.840.113635.100.6.2.1` on `x5c[1]`.
   - `IsCA == false` on leaf; `BasicConstraintsValid && IsCA` on intermediate and pinned root; `KeyUsageDigitalSignature` on leaf (when present) and `KeyUsageCertSign` on intermediate and root (when present).
   - Uncompressed 65-byte ECDSA P-256 leaf public key (`0x04 || x || y`, zero unused bits).
   - Extended Key Usage on leaf and intermediate must be absent or include `id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`); empty or unrelated EKU extensions are rejected, and `crypto/x509` path verification requests `ExtKeyUsageCodeSigning` so custom roots with narrower EKU restrictions are enforced too.
   - Inclusive UTC validity `[NotBefore, NotAfter]` on all three certificates against the host UTC clock (or caller-supplied `*At` timestamp). Unverified payload `signedDate` is never used as the clock.
   - Explicit `leaf -> intermediate -> pinned root` signature verification plus `crypto/x509` path validation requiring an exact 3-certificate chain (preventing intermediate bypass).
4. **ES256 signature:** Strict raw URL-safe base64 decoding of an exact 64-byte IEEE P1363 `(r || s)` signature verified over `header_b64 + "." + payload_b64` (ASN.1 DER signatures are rejected).
5. **Identity and nested JWS enforcement (per method):** All methods reject invalid UTF-8, unpaired UTF-16 surrogates, Unicode noncharacters (RFC 7493 §2.1), duplicate JSON keys anywhere in the object tree, `"Xcode"` environments, and `null` elements in string arrays. Exact identity claims enforced per method:
   - `VerifyTransaction[At]`: verifies `bundleId` and `environment`; compares `appAppleId` only when configured on the verifier and present in the payload (Apple may omit `appAppleId` on StoreKit 2 transaction JWSs even in Production).
   - `VerifyRenewalInfo[At]`: verifies Apple signature, `x5c` chain, and `environment` only (Apple's renewal payload carries `originalTransactionId` and `environment` without `bundleId` or `appAppleId`, and both required fields also appear on transactions). Standalone callers must pass only JWSs from trusted renewal provenance and bind `OriginalTransactionID` to a previously app-bound subscription before updating state. Nested renewals returned by `VerifyNotification[At]` inherit app identity from the signed outer notification container.
   - `VerifyAppTransaction[At]`: verifies `bundleId`, `receiptType` (environment), and requires `appAppleId` when configured on the verifier (mandatory for Production).
   - `VerifyNotification[At]`: enforces mutual exclusivity across all five V2 notification containers (`data`, `summary`, `appData`, `externalPurchaseToken`, `unclaimInfo`), requires `bundleId` and (when configured, mandatory for Production) `appAppleId`, checks `environment` on the four standard containers or derives the environment from the `externalPurchaseId` prefix (`SANDBOX` -> `Sandbox`, else `Production`) on `externalPurchaseToken`, and verifies nested `signedTransactionInfo`, `signedRenewalInfo`, and `signedAppTransactionInfo` at the same timestamp.

## Webhook middleware hardening

- **Bounded streaming reads and read deadlines:** `laravelappstore.VerifyNotification` reads incoming request bodies incrementally up to `MaxBodyBytes` (default 64 KiB) without overflow, caps consecutive zero-byte `(0, nil)` reads at 100, and returns `413 Payload Too Large` before downstream handlers run. The empty-read counter does not bound a blocked or slowly trickling TCP connection; configure an HTTP server or reverse-proxy body-read deadline (such as `http.Server.ReadTimeout` or `http.ResponseController.SetReadDeadline`).
- **Envelope strictness and trailer caveat:** `ParseNotificationEnvelope` rejects invalid UTF-8, unpaired surrogates, Unicode noncharacters, duplicate keys anywhere in the JSON document, and any case-folded alias of `signedPayload` (even when canonical `signedPayload` is present). `VerifyNotification` rejects announced `Trailer` headers and Go-populated `r.Trailer` maps visible to it (`400 Bad Request`); note that Go's HTTP/2 server exposes only predeclared trailer fields, and Laravel's request copy may not observe unannounced HTTP/1.1 trailers. Downstream business logic must read the verified notification from `VerifiedNotificationFrom(r)` rather than re-decoding the restored transport `r.Body`.
- **Generic error responses:** Rejected webhooks return short static plain-text messages (`400`, `401`, `413`, `500`) without echoing internal cryptographic or parser error text.
- **Laravel middleware ordering:** Mount `VerifyNotification` on `Routes.Bare` or `Routes.API` so CSRF middleware does not reject Apple's POST requests. Laravel for Go v0.7.0's default global middleware stack runs `go.laravel.com/middleware.SpoofMethods` before routing (so `Routes.Bare` and `Routes.API` do not exclude it) and inspects `X-HTTP-Method-Override`, the `_method` query parameter (which applies even to `application/json` requests), and `_method` form fields; remove `SpoofMethods` in `laravel.Options.Middleware` if webhook deliveries could carry those fields. If you raise `MaxBodyBytes` above Laravel's 2 MiB `web.Limits.Body` default, raise the route's matching `Limits.Body`.
- **Safe formatting:** `appstore.Verifier`, `laravelappstore.Config`, `laravelappstore.Service`, and `laravelappstore.VerifyNotification` implement value-receiver `String`, `GoString`, `Format`, `LogValue`, `MarshalText`, and `MarshalJSON` methods that omit raw certificate DER bytes and internal error strings. Verified transaction and notification structs contain business identifiers and raw JSON values; log only the specific fields you need.

## Offline revocation and application duties

- **No OCSP or CRL network calls:** Verification runs offline against the embedded root and current UTC clock. Online revocation checks are out of scope for v0.1.0.
- **Keep host clocks accurate:** Run NTP on servers verifying JWS chains.
- **Bind client-submitted purchases to accounts:** A valid StoreKit 2 transaction proves Apple signed it for your app, not that it belongs to the calling user. Match `tx.AppAccountToken` to the authenticated customer's server-side token (or match `tx.OriginalTransactionID` to an existing server-side account binding) before granting access.
- **Deduplicate and order state:** Record `VerifiedNotification.Payload.NotificationUUID` for idempotency and apply transaction updates monotonically by `SignedDate` / `TransactionID`.
- **Check entitlement status:** Always check `StoreKitTransaction.EntitlementStatus(nowMs)` or `ProductTierMap.ResolveTransaction` for expiry, revocation, and upgrade supersession (`isUpgraded == true` -> `EntitlementSuperseded`, where you must resolve the replacement transaction) before granting access.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub's private vulnerability reporting on `bowerbird-si/laravel-go-app-store`, as described in [`SECURITY.md`](../SECURITY.md).
