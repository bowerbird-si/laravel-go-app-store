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
   - *Control:* Chain verification validates RFC 5280 signatures and constraints (`leaf -> intermediate -> pinned root`) using `crypto/x509`, verifies that the leaf was signed directly by `x5c[1]` and `x5c[1]` was signed by `x5c[2]` (preventing intermediate bypass via a direct leaf-to-root shortcut), and checks EKU extensions on leaf and intermediate (permitting absent EKU or `ExtKeyUsageCodeSigning` `1.3.6.1.5.5.7.3.3`, while rejecting empty or unrelated EKU extensions).

3. **Malformed or non-canonical ES256 signatures**
   - *Control:* `authenticate` decodes the JWS signature with `base64.RawURLEncoding.Strict()`, requires an exact 64-byte raw IEEE P1363 `(r || s)` signature (rejecting ASN.1 DER signatures), and verifies it over `header_b64 + "." + payload_b64` using `crypto/ecdsa` and `crypto/sha256`.

4. **Timestamp manipulation via unverified payload `signedDate`**
   - *Control:* `VerifyTransaction`, `VerifyRenewalInfo`, `VerifyAppTransaction`, and `VerifyNotification` sample the host UTC clock (`time.Now()`). The `*At` methods accept an explicit caller-supplied UTC Unix timestamp in seconds. Unverified payload fields are never used as the certificate verification clock.

5. **Cross-app, cross-environment, or tampered nested JWS replay**
   - *Control:* `NewVerifier` rejects empty, whitespace, or control-character bundle IDs and requires a positive `appAppleId` for `EnvironmentProduction`. `ParseEnvironment` accepts only `"Production"` and `"Sandbox"` (rejecting `"Xcode"`).
   - *Control:* `VerifyNotificationAt` enforces Apple's mutual-exclusivity rule across all five V2 containers (`data`, `summary`, `appData`, `externalPurchaseToken`, `unclaimInfo`), validates `bundleId`, `environment`, and `appAppleId`, rejects duplicate JSON keys and `null` string-array elements, and verifies nested `signedTransactionInfo`, `signedRenewalInfo`, and `signedAppTransactionInfo` at the same timestamp before returning `VerifiedNotification`.

6. **Unbounded HTTP request body allocation, trailers, and premature handler execution**
   - *Control:* `laravelappstore.VerifyNotification` reads request bodies incrementally in 32 KiB chunks with overflow-safe remaining-byte accounting (default 64 KiB via `DefaultMaxBodyBytes`), bounds consecutive empty reads (`100`), rejects read errors (`400 Bad Request`), HTTP trailers (`Trailer` header or Go-populated `r.Trailer`, `400 Bad Request`), and oversized bodies (`413 Payload Too Large`), parses `{"signedPayload": "..."}` strictly (`400 Bad Request` on malformed JSON or missing/empty/duplicate keys), verifies outer and nested JWS before calling the next handler (`401 Unauthorized`, `413 Payload Too Large` on `ErrJWSTooLarge`, `500 Internal Server Error` on misconfiguration or pre-epoch clock) with generic static plain-text messages, and restores `r.Body`, `r.ContentLength`, and `r.GetBody` for downstream handlers.
   - *Control:* `Verifier`, `laravelappstore.Config`, `laravelappstore.Service`, and `laravelappstore.VerifyNotification` implement value-receiver `String`, `GoString`, `Format`, `LogValue`, `MarshalText`, and `MarshalJSON` methods that omit raw certificate DER bytes and internal error details.

7. **Memory safety and fuzzing**
   - *Control:* Root package `appstore` is 100% Go standard library with no `unsafe`. Four Go native fuzz targets (`FuzzVerifyJWSAndX5C`, `FuzzVerifyNotification`, `FuzzProductTierMap`, and `laravelappstore.FuzzEnvelopeAndMiddleware`) have 24 committed synthetic corpus files (`testdata/fuzz/...` and `laravelappstore/testdata/fuzz/...`).

## Application responsibilities and explicit limitations

- **Offline certificate validation only:** v0.1.0 does not perform online OCSP or CRL revocation checks.
- **Replay deduplication and state ordering:** Deduplicate by `VerifiedNotification.Payload.NotificationUUID` and persist monotonic transaction state (`SignedDate` / `TransactionID`).
- **Host clock accuracy:** Keep host clocks synchronized via NTP.
- **Entitlement checks:** Always evaluate `StoreKitTransaction.EntitlementStatus(nowMs)` or `ProductTierMap.ResolveTransaction` rather than assuming a valid signature implies an active entitlement.
