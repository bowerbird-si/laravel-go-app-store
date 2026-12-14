package appstore

import "errors"

// Sentinel errors returned by [NewVerifier] and [Verifier] verification methods.
// Error messages are static and never echo untrusted JWS tokens or payloads.
var (
	// ErrInvalidBundleID reports an empty bundle identifier or one containing
	// whitespace or control characters.
	ErrInvalidBundleID = errors.New("appstore: invalid bundle identifier configuration")

	// ErrInvalidAppAppleID reports a non-positive App Store application identifier.
	ErrInvalidAppAppleID = errors.New("appstore: invalid App Store application identifier configuration")

	// ErrMissingAppAppleID reports that a required App Store application identifier is absent.
	ErrMissingAppAppleID = errors.New("appstore: missing App Store application identifier")

	// ErrInvalidJWSLimit reports a configured JWS byte cap outside [1, 1 MiB].
	ErrInvalidJWSLimit = errors.New("appstore: invalid JWS byte limit")

	// ErrInvalidTrustAnchors reports an empty root set or a malformed/non-CA/non-v3 root certificate.
	ErrInvalidTrustAnchors = errors.New("appstore: invalid pinned root certificates")

	// ErrJWSTooLarge reports a compact JWS exceeding the configured byte limit.
	ErrJWSTooLarge = errors.New("appstore: JWS exceeds the configured byte limit")

	// ErrInvalidJWS reports a structurally invalid compact JWS.
	ErrInvalidJWS = errors.New("appstore: invalid compact JWS")

	// ErrInvalidHeader reports a malformed protected header or unsupported critical parameters (`crit`/`b64`).
	ErrInvalidHeader = errors.New("appstore: invalid protected JWS header")

	// ErrUnsupportedAlgorithm reports a missing JWS `alg` or one other than `ES256`.
	ErrUnsupportedAlgorithm = errors.New("appstore: unsupported JWS algorithm")

	// ErrInvalidCertificateList reports a missing, wrong-length, or malformed `x5c` list.
	ErrInvalidCertificateList = errors.New("appstore: invalid JWS certificate list")

	// ErrUntrustedRoot reports that `x5c[2]` does not match any configured pinned root.
	ErrUntrustedRoot = errors.New("appstore: untrusted JWS root certificate")

	// ErrInvalidCertificateProfile reports that a certificate violates the App Store X.509 v3 profile.
	ErrInvalidCertificateProfile = errors.New("appstore: invalid App Store signing certificate profile")

	// ErrInvalidCertificateChain reports that the certificate path failed RFC 5280 validation at the chosen time.
	ErrInvalidCertificateChain = errors.New("appstore: App Store signing certificate path verification failed")

	// ErrInvalidSignature reports a malformed or cryptographically invalid 64-byte ES256 signature.
	ErrInvalidSignature = errors.New("appstore: invalid JWS signature")

	// ErrInvalidPayload reports invalid payload encoding, JSON syntax, or field types.
	ErrInvalidPayload = errors.New("appstore: invalid signed App Store payload")

	// ErrMissingBundleID reports that the authenticated payload lacks `bundleId`.
	ErrMissingBundleID = errors.New("appstore: missing bundle identifier")

	// ErrBundleIDMismatch reports that `bundleId` differs from the configured bundle identifier.
	ErrBundleIDMismatch = errors.New("appstore: bundle identifier mismatch")

	// ErrMissingEnvironment reports that the authenticated payload lacks a signing environment.
	ErrMissingEnvironment = errors.New("appstore: missing App Store environment")

	// ErrEnvironmentMismatch reports that the signing environment differs from the verifier's environment.
	ErrEnvironmentMismatch = errors.New("appstore: App Store environment mismatch")

	// ErrUnsupportedEnvironment reports an environment other than `Production` or `Sandbox`.
	ErrUnsupportedEnvironment = errors.New("appstore: unsupported App Store environment")

	// ErrAppAppleIDMismatch reports that `appAppleId` differs from the configured application identifier.
	ErrAppAppleIDMismatch = errors.New("appstore: App Store application identifier mismatch")

	// ErrMissingNotificationIdentity reports a notification lacking any identity container
	// (`data`, `summary`, `appData`, `externalPurchaseToken`, or `unclaimInfo`).
	ErrMissingNotificationIdentity = errors.New("appstore: missing App Store notification identity")

	// ErrMultipleNotificationContainers reports a notification carrying more than one
	// mutually exclusive container.
	ErrMultipleNotificationContainers = errors.New("appstore: multiple mutually exclusive App Store notification containers")

	// ErrInvalidClock reports that the host clock cannot be represented as non-negative Unix seconds.
	ErrInvalidClock = errors.New("appstore: invalid system clock")
)
