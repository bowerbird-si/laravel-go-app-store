# Threat Model: `laravel-go-app-store`

`laravel-go-app-store` is a security-sensitive package (`security_sensitive = true`) sitting on the trust boundary between untrusted network callers (App Store Server Notifications V2 webhooks or client-submitted StoreKit 2 JWS payloads) and application entitlement logic.

## Assets

- Integrity and authenticity of StoreKit 2 transactions (`StoreKitTransaction`), subscription renewal records (`RenewalInfo`), app transactions (`AppTransaction`), and App Store Server Notifications V2 (`VerifiedNotification`).
- Application entitlement boundaries (bundle identity, environment separation between `Production` and `Sandbox`, and `appAppleId` isolation).
- Availability of the HTTP endpoint receiving untrusted JSON notification bodies.

## Threats and implemented controls

1. **Unverified JWS payload acceptance or algorithm downgrade**
   - *Control:* The package exposes no unverified JWS decoding API. `Verifier.authenticate` enforces an inclusive compact JWS byte limit (`DefaultMaxJWSBytes = 64 KiB`, configurable 1 byte to 1 MiB), restricts characters to URL-safe base64url plus `.`, requires exactly three non-empty segments, parses the protected JSON object header with strict exact-case duplicate-rejecting decoding, requires `alg == "ES256"`, and rejects `crit` and `b64` parameters. Payload decoding occurs only after `x5c` chain and ES256 signature verification succeed.

2. **Untrusted, self-signed, substituted, or non-App-Store certificate chains**
   - *Control:* `verifyChain` requires `x5c` to contain exactly three non-null standard-base64 DER certificates (`[leaf, intermediate, root]`), rejecting URL-safe alphabet/whitespace, capping each DER certificate at 16 KiB, and requiring zero trailing ASN.1 bytes. `x5c[2]` must match a pinned root DER byte for byte (default: embedded `AppleRootCAG3DER()`, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`), and the verification timestamp must lie within `[NotBefore, NotAfter]` inclusive for root, intermediate, and leaf.
   - *Control:* Profile checks require X.509 v3 (`Version == 3`), unique Apple leaf marker OID `1.2.840.113635.100.6.11.1`, unique Apple intermediate marker OID `1.2.840.113635.100.6.2.1`, leaf `IsCA == false`, intermediate and root `BasicConstraintsValid && IsCA == true`, leaf `KeyUsageDigitalSignature` (when KeyUsage present), intermediate and root `KeyUsageCertSign` (when KeyUsage present), and an uncompressed 65-byte ECDSA P-256 leaf public key (`0x04 || x || y`, zero unused bits).
   - *Control:* Chain verification validates RFC 5280 signatures and constraints (`leaf -> intermediate -> pinned root`) using `crypto/x509` with `ExtKeyUsageCodeSigning` (enforcing narrower EKU restrictions on custom roots as well), verifies that the leaf was signed directly by `x5c[1]` and `x5c[1]` was signed by `x5c[2]` (preventing intermediate bypass via a direct leaf-to-root shortcut), and checks EKU extensions on leaf and intermediate (permitting absent EKU or `ExtKeyUsageCodeSigning` `1.3.6.1.5.5.7.3.3`, while rejecting empty or unrelated EKU extensions).

3. **Malformed or non-canonical ES256 signatures**
   - *Control:* `authenticate` decodes the JWS signature with `base64.RawURLEncoding.Strict()`, requires an exact 64-byte raw IEEE P1363 `(r || s)` signature (rejecting ASN.1 DER signatures), and verifies it over `header_b64 + "." + payload_b64` using `crypto/ecdsa` and `crypto/sha256`.

4. **Timestamp manipulation via unverified payload `signedDate`**
   - *Control:* `VerifyTransaction`, `VerifyRenewalInfo`, `VerifyAppTransaction`, and `VerifyNotification` sample the host UTC clock (`time.Now()`). The `*At` methods accept an explicit caller-supplied UTC Unix timestamp in seconds. Unverified payload fields are never used as the certificate verification clock.

5. **Cross-app, cross-environment, malformed Unicode, duplicate keys, or tampered nested JWS replay**
   - *Control:* `NewVerifier` rejects empty, whitespace, or control-character bundle IDs and requires a positive `appAppleId` for `EnvironmentProduction`. `ParseEnvironment` accepts only `"Production"` and `"Sandbox"` (rejecting `"Xcode"`).
   - *Control:* All header, envelope, and payload decoders use `encoding/json/jsontext` / `encoding/json/v2` with strict RFC 7493 checks, rejecting invalid UTF-8, unpaired UTF-16 surrogates, Unicode noncharacters (RFC 7493 §2.1, literal or escaped) in any member name or string value, duplicate keys anywhere in the JSON document (including ignored nested objects), and `null` elements inside string arrays.
   - *Control:* Per-method claim enforcement matches Apple's schema: `VerifyTransaction[At]` verifies `bundleId`, `environment`, and compares `appAppleId` only when configured on the verifier and present in the transaction payload (Apple may omit `appAppleId` on transaction JWSs even in Production); `VerifyRenewalInfo[At]` verifies Apple signature, `x5c` chain, and `environment` only (Apple renewal payloads lack `bundleId` and `appAppleId`; standalone callers must verify provenance and match `OriginalTransactionID` to a previously app-bound subscription); `VerifyAppTransaction[At]` verifies `bundleId`, `receiptType`, and requires `appAppleId` when configured; `VerifyNotificationAt` enforces mutual exclusivity across all five V2 containers (`data`, `summary`, `appData`, `externalPurchaseToken`, `unclaimInfo`), validates `bundleId`, `appAppleId` (when configured), and environment (`environment` on the four standard containers or derived from `externalPurchaseId`'s `SANDBOX` prefix on `externalPurchaseToken`), and verifies nested `signedTransactionInfo`, `signedRenewalInfo`, and `signedAppTransactionInfo` at the same timestamp.
   - *Control:* `StoreKitTransaction.EntitlementStatus` reports `EntitlementRevoked` > `EntitlementSuperseded` (`isUpgraded == true`) > `EntitlementExpired` > `EntitlementActive`, and `ProductTierMap.ResolveTransaction` refuses to resolve superseded transactions to their old paid tier.

6. **Unbounded HTTP request body allocation, case-folded envelope confusion, trailers, and premature handler execution**
   - *Control:* `laravelappstore.VerifyNotification` reads request bodies incrementally in 32 KiB chunks with overflow-safe remaining-byte accounting (default 64 KiB via `DefaultMaxBodyBytes`), bounds consecutive empty `(0, nil)` reads (`100`), rejects read errors (`400 Bad Request`), HTTP trailers visible to it (`Trailer` header or Go-populated `r.Trailer`, `400 Bad Request`; note Go's HTTP/2 server exposes only predeclared trailers and Laravel's request copy may not observe unannounced HTTP/1.1 trailers), and oversized bodies (`413 Payload Too Large`).
   - *Control:* `ParseNotificationEnvelope` rejects invalid UTF-8, unpaired surrogates, recursive duplicate keys, and any case-folded alias of `signedPayload` (including when canonical `signedPayload` is also present). The middleware verifies outer and nested JWS before calling the next handler (`401 Unauthorized`, `413 Payload Too Large` on `ErrJWSTooLarge`, `500 Internal Server Error` on misconfiguration or pre-epoch clock) with generic static plain-text messages, attaches `*VerifiedNotification` via `VerifiedNotificationFrom`, and restores the original transport body bytes on `r.Body` for archiving only.
   - *Control:* `Verifier`, `laravelappstore.Config`, `laravelappstore.Service`, and `laravelappstore.VerifyNotification` implement value-receiver `String`, `GoString`, `Format`, `LogValue`, `MarshalText`, and `MarshalJSON` methods that omit raw certificate DER bytes and internal error details.

7. **Memory safety and fuzzing**
   - *Control:* Root package `appstore` is 100% Go standard library with no `unsafe`. Five Go native fuzz targets (`FuzzVerifyJWSAndX5C`, `FuzzVerifyNotification`, `FuzzAuthenticatedPayloads`, `FuzzProductTierMap`, and `laravelappstore.FuzzEnvelopeAndMiddleware`) have 30 committed synthetic corpus files (`testdata/fuzz/...` and `laravelappstore/testdata/fuzz/...`).

## Application responsibilities and explicit limitations

- **Offline certificate validation only:** v0.1.0 does not perform online OCSP or CRL revocation checks.
- **Customer account binding:** Before granting access from a client-submitted transaction JWS, bind `StoreKitTransaction.AppAccountToken` to the authenticated customer's server-side token (or match `OriginalTransactionID` to an existing server-side purchase-to-account binding).
- **Standalone renewal provenance:** Do not pass unauthenticated or cross-app JWS strings directly to `VerifyRenewalInfo` without trusted renewal provenance and an existing app-bound `OriginalTransactionID` record.
- **HTTP server timeouts and Laravel global middleware:** Configure HTTP server or proxy body-read deadlines (`http.Server.ReadTimeout`) for slow/stalled clients. Laravel for Go v0.7.0's default global `SpoofMethods` middleware runs before routing even on `Routes.Bare` and `Routes.API` and inspects `X-HTTP-Method-Override`, the `_method` query parameter (including on `application/json` requests), and `_method` form fields; remove it in `laravel.Options.Middleware` if webhook requests could carry those fields.
- **Replay deduplication and state ordering:** Deduplicate by `VerifiedNotification.Payload.NotificationUUID` and persist monotonic transaction state (`SignedDate` / `TransactionID`).
- **Host clock accuracy:** Keep host clocks synchronized via NTP.
- **Entitlement checks:** Always evaluate `StoreKitTransaction.EntitlementStatus(nowMs)` or `ProductTierMap.ResolveTransaction`, and resolve the replacement transaction when `EntitlementSuperseded` is returned.
