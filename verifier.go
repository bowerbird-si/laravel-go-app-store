package appstore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// DefaultMaxJWSBytes is the default inclusive byte limit for one compact JWS (64 KiB).
	DefaultMaxJWSBytes = 64 * 1024
	// MaxAllowedJWSBytes is the maximum configurable compact JWS byte limit (1 MiB).
	MaxAllowedJWSBytes = 1024 * 1024
)

// VerifierOption configures a [Verifier].
type VerifierOption func(*verifierConfig)

type verifierConfig struct {
	appAppleID  *int64
	roots       [][]byte
	maxJWSBytes int
}

// WithAppAppleID configures the expected numeric App Store application
// identifier. Production requires a positive ID; when set on Sandbox, payloads
// must match it.
func WithAppAppleID(appAppleID int64) VerifierOption {
	return func(cfg *verifierConfig) {
		v := appAppleID
		cfg.appAppleID = &v
	}
}

// WithAdditionalRootDER appends an additional DER-encoded trust anchor to the
// current root set (preserving Apple Root CA - G3 by default).
func WithAdditionalRootDER(der []byte) VerifierOption {
	return func(cfg *verifierConfig) {
		cfg.roots = append(cfg.roots, bytes.Clone(der))
	}
}

// WithRootCertificatesDER replaces the trust anchor set with caller-supplied
// DER-encoded root certificates.
func WithRootCertificatesDER(roots [][]byte) VerifierOption {
	return func(cfg *verifierConfig) {
		cp := make([][]byte, len(roots))
		for i, r := range roots {
			cp[i] = bytes.Clone(r)
		}
		cfg.roots = cp
	}
}

// WithMaxJWSBytes sets the inclusive byte cap for each compact JWS (outer and
// nested independently), between 1 byte and [MaxAllowedJWSBytes] (1 MiB).
func WithMaxJWSBytes(maxBytes int) VerifierOption {
	return func(cfg *verifierConfig) {
		cfg.maxJWSBytes = maxBytes
	}
}

// Verifier cryptographically authenticates StoreKit 2 JWS payloads and App Store
// Server Notifications V2 for a single application and environment.
//
// The default trust anchor is Apple Root CA - G3 ([AppleRootCAG3DER]).
// Verification runs locally against the chosen UTC timestamp without making
// online OCSP or CRL requests. Verifier is immutable and safe for concurrent use.
type Verifier struct {
	environment Environment
	bundleID    string
	appAppleID  *int64
	roots       []pinnedRoot
	maxJWSBytes int
}

// NewVerifier validates the configuration and constructs a [Verifier].
// [EnvironmentProduction] requires [WithAppAppleID] with a positive ID.
func NewVerifier(env Environment, bundleID string, opts ...VerifierOption) (*Verifier, error) {
	parsedEnv, err := ParseEnvironment(string(env))
	if err != nil {
		return nil, err
	}
	if bundleID == "" || strings.IndexFunc(bundleID, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return nil, ErrInvalidBundleID
	}

	cfg := verifierConfig{
		roots:       [][]byte{AppleRootCAG3DER()},
		maxJWSBytes: DefaultMaxJWSBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if parsedEnv == EnvironmentProduction && cfg.appAppleID == nil {
		return nil, ErrMissingAppAppleID
	}
	if cfg.appAppleID != nil && *cfg.appAppleID <= 0 {
		return nil, ErrInvalidAppAppleID
	}
	if cfg.maxJWSBytes < 1 || cfg.maxJWSBytes > MaxAllowedJWSBytes {
		return nil, ErrInvalidJWSLimit
	}
	if len(cfg.roots) == 0 {
		return nil, ErrInvalidTrustAnchors
	}

	pinned := make([]pinnedRoot, len(cfg.roots))
	for i, der := range cfg.roots {
		r, err := newPinnedRoot(der)
		if err != nil {
			return nil, err
		}
		pinned[i] = r
	}

	return &Verifier{
		environment: parsedEnv,
		bundleID:    bundleID,
		appAppleID:  cfg.appAppleID,
		roots:       pinned,
		maxJWSBytes: cfg.maxJWSBytes,
	}, nil
}

// String formats v safely with configuration metadata.
func (v Verifier) String() string {
	appID := "<none>"
	if v.appAppleID != nil {
		appID = fmt.Sprintf("%d", *v.appAppleID)
	}
	return fmt.Sprintf("appstore.Verifier{Environment:%s, BundleID:%q, AppAppleID:%s, PinnedRoots:%d, MaxJWSBytes:%d}",
		v.environment, v.bundleID, appID, len(v.roots), v.maxJWSBytes)
}

// GoString implements [fmt.GoStringer].
func (v Verifier) GoString() string {
	return v.String()
}

// Format implements [fmt.Formatter].
func (v Verifier) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(v.String()))
}

// LogValue implements [slog.LogValuer].
func (v Verifier) LogValue() slog.Value {
	return slog.StringValue(v.String())
}

// MarshalText implements [encoding.TextMarshaler].
func (v Verifier) MarshalText() ([]byte, error) {
	return []byte(v.String()), nil
}

// MarshalJSON implements [json.Marshaler].
func (v Verifier) MarshalJSON() ([]byte, error) {
	return json.Marshal(v.String())
}

// VerifyTransaction verifies and decodes a StoreKit 2 transaction JWS at the
// current host UTC time.
//
// It verifies the ES256 signature, x5c chain, `bundleId`, and `environment`.
// Because Apple may omit `appAppleId` from StoreKit 2 transaction JWS payloads
// even in Production, `appAppleId` is checked only when configured on the
// verifier and present in the transaction payload. Callers granting customer
// entitlements from a client-submitted transaction should also bind the
// transaction to the authenticated account (for example via `AppAccountToken`)
// and check [StoreKitTransaction.EntitlementStatus].
func (v *Verifier) VerifyTransaction(jws string) (StoreKitTransaction, error) {
	now, err := currentUnixSecs()
	if err != nil {
		return StoreKitTransaction{}, err
	}
	return v.VerifyTransactionAt(jws, now)
}

// VerifyTransactionAt verifies and decodes a StoreKit 2 transaction JWS at the
// caller-supplied UTC Unix timestamp in seconds. See [Verifier.VerifyTransaction]
// for the exact claims enforced.
func (v *Verifier) VerifyTransactionAt(jws string, unixSecs uint64) (StoreKitTransaction, error) {
	payload, err := v.authenticate(jws, unixSecs)
	if err != nil {
		return StoreKitTransaction{}, err
	}
	fields, err := parseStrictJSONObject(payload)
	if err != nil {
		return StoreKitTransaction{}, ErrInvalidPayload
	}
	claims, err := extractAppClaims(fields)
	if err != nil {
		return StoreKitTransaction{}, err
	}
	if err := v.checkIdentity(claims, false); err != nil {
		return StoreKitTransaction{}, err
	}
	tx, err := decodeStoreKitTransaction(fields)
	if err != nil {
		return StoreKitTransaction{}, err
	}
	return tx, nil
}

// VerifyRenewalInfo verifies and decodes StoreKit 2 subscription renewal
// information at the current host UTC time.
//
// Apple's `JWSRenewalInfoDecodedPayload` carries `originalTransactionId` and
// `environment` but does not carry `bundleId` or `appAppleId`, and its required
// fields also appear on transaction JWS payloads. Standalone calls therefore
// authenticate the Apple signature, x5c chain, and `environment` only. Supply
// only JWS values obtained from trusted renewal provenance (such as the App
// Store Server API renewal field or a verified notification) and match
// `OriginalTransactionID` to a previously app-bound subscription before
// updating state. Nested renewals returned by [Verifier.VerifyNotification]
// inherit app identity from the signed outer notification container.
func (v *Verifier) VerifyRenewalInfo(jws string) (RenewalInfo, error) {
	now, err := currentUnixSecs()
	if err != nil {
		return RenewalInfo{}, err
	}
	return v.VerifyRenewalInfoAt(jws, now)
}

// VerifyRenewalInfoAt verifies and decodes StoreKit 2 subscription renewal
// information at the caller-supplied UTC Unix timestamp in seconds. See
// [Verifier.VerifyRenewalInfo] for provenance and identity guarantees.
func (v *Verifier) VerifyRenewalInfoAt(jws string, unixSecs uint64) (RenewalInfo, error) {
	payload, err := v.authenticate(jws, unixSecs)
	if err != nil {
		return RenewalInfo{}, err
	}
	fields, err := parseStrictJSONObject(payload)
	if err != nil {
		return RenewalInfo{}, ErrInvalidPayload
	}
	envStr, err := optionalString(fields, "environment")
	if err != nil {
		return RenewalInfo{}, ErrInvalidPayload
	}
	if err := v.checkEnvironment(envStr); err != nil {
		return RenewalInfo{}, err
	}
	info, err := decodeRenewalInfo(fields)
	if err != nil {
		return RenewalInfo{}, err
	}
	return info, nil
}

// VerifyAppTransaction verifies and decodes a StoreKit 2 app transaction JWS
// at the current host UTC time.
//
// It verifies the ES256 signature, x5c chain, `bundleId`, `receiptType`
// (environment), and requires `appAppleId` to match when configured on the
// verifier (mandatory for [EnvironmentProduction]).
func (v *Verifier) VerifyAppTransaction(jws string) (AppTransaction, error) {
	now, err := currentUnixSecs()
	if err != nil {
		return AppTransaction{}, err
	}
	return v.VerifyAppTransactionAt(jws, now)
}

// VerifyAppTransactionAt verifies and decodes a StoreKit 2 app transaction JWS
// at the caller-supplied UTC Unix timestamp in seconds. See
// [Verifier.VerifyAppTransaction] for the exact claims enforced.
func (v *Verifier) VerifyAppTransactionAt(jws string, unixSecs uint64) (AppTransaction, error) {
	payload, err := v.authenticate(jws, unixSecs)
	if err != nil {
		return AppTransaction{}, err
	}
	fields, err := parseStrictJSONObject(payload)
	if err != nil {
		return AppTransaction{}, ErrInvalidPayload
	}
	bundleID, err := optionalString(fields, "bundleId")
	if err != nil {
		return AppTransaction{}, ErrInvalidPayload
	}
	receiptType, err := optionalString(fields, "receiptType")
	if err != nil {
		return AppTransaction{}, ErrInvalidPayload
	}
	appAppleID, err := optionalInt64(fields, "appAppleId")
	if err != nil {
		return AppTransaction{}, ErrInvalidPayload
	}
	if err := v.checkIdentity(appClaims{
		bundleID:    bundleID,
		environment: receiptType,
		appAppleID:  appAppleID,
	}, true); err != nil {
		return AppTransaction{}, err
	}
	appTx, err := decodeAppTransaction(fields)
	if err != nil {
		return AppTransaction{}, err
	}
	return appTx, nil
}

// VerifyNotification verifies an App Store Server Notifications V2 JWS and all
// nested signed payloads at the current host UTC time.
//
// It verifies the outer ES256 signature and x5c chain, enforces mutual
// exclusivity across all five V2 notification containers, checks `bundleId`,
// `appAppleId` (required when configured, mandatory for [EnvironmentProduction]),
// and environment (`environment` on `data`, `summary`, `appData`, and
// `unclaimInfo`, or derived from the `externalPurchaseId` prefix on
// `externalPurchaseToken`), and verifies any nested `signedTransactionInfo`,
// `signedRenewalInfo`, and `signedAppTransactionInfo` JWS payloads at the same
// timestamp.
func (v *Verifier) VerifyNotification(jws string) (VerifiedNotification, error) {
	now, err := currentUnixSecs()
	if err != nil {
		return VerifiedNotification{}, err
	}
	return v.VerifyNotificationAt(jws, now)
}

// VerifyNotificationAt verifies an App Store Server Notifications V2 JWS and
// all nested signed payloads at the same caller-supplied UTC Unix timestamp in
// seconds.
func (v *Verifier) VerifyNotificationAt(jws string, unixSecs uint64) (VerifiedNotification, error) {
	payloadBytes, err := v.authenticate(jws, unixSecs)
	if err != nil {
		return VerifiedNotification{}, err
	}
	fields, err := parseStrictJSONObject(payloadBytes)
	if err != nil {
		return VerifiedNotification{}, ErrInvalidPayload
	}

	presentStandard := make([]string, 0, 4)
	for _, key := range []string{"data", "summary", "appData", "unclaimInfo"} {
		if raw, ok := nonNullField(fields, key); ok && len(raw) > 0 {
			presentStandard = append(presentStandard, key)
		}
	}
	extRaw, hasExt := nonNullField(fields, "externalPurchaseToken")
	containerCount := len(presentStandard)
	if hasExt {
		containerCount++
	}
	switch containerCount {
	case 0:
		return VerifiedNotification{}, ErrMissingNotificationIdentity
	case 1:
	default:
		return VerifiedNotification{}, ErrMultipleNotificationContainers
	}

	if len(presentStandard) == 1 {
		containerFields, err := parseStrictJSONObject(fields[presentStandard[0]])
		if err != nil {
			return VerifiedNotification{}, ErrInvalidPayload
		}
		claims, err := extractAppClaims(containerFields)
		if err != nil {
			return VerifiedNotification{}, err
		}
		if err := v.checkIdentity(claims, true); err != nil {
			return VerifiedNotification{}, err
		}
	} else {
		extFields, err := parseStrictJSONObject(extRaw)
		if err != nil {
			return VerifiedNotification{}, ErrInvalidPayload
		}
		purchaseID, err := optionalString(extFields, "externalPurchaseId")
		if err != nil || purchaseID == nil || *purchaseID == "" {
			return VerifiedNotification{}, ErrInvalidPayload
		}
		bundleID, err := optionalString(extFields, "bundleId")
		if err != nil {
			return VerifiedNotification{}, ErrInvalidPayload
		}
		appAppleID, err := optionalInt64(extFields, "appAppleId")
		if err != nil {
			return VerifiedNotification{}, ErrInvalidPayload
		}
		envStr := string(EnvironmentProduction)
		if strings.HasPrefix(*purchaseID, "SANDBOX") {
			envStr = string(EnvironmentSandbox)
		}
		if err := v.checkIdentity(appClaims{
			bundleID:    bundleID,
			environment: &envStr,
			appAppleID:  appAppleID,
		}, true); err != nil {
			return VerifiedNotification{}, err
		}
	}

	notePayload, err := decodeNotificationPayload(fields)
	if err != nil {
		return VerifiedNotification{}, err
	}

	out := VerifiedNotification{Payload: notePayload}
	if notePayload.Data != nil {
		if notePayload.Data.SignedTransactionInfo != nil {
			tx, err := v.VerifyTransactionAt(*notePayload.Data.SignedTransactionInfo, unixSecs)
			if err != nil {
				return VerifiedNotification{}, err
			}
			out.Transaction = &tx
		}
		if notePayload.Data.SignedRenewalInfo != nil {
			ren, err := v.VerifyRenewalInfoAt(*notePayload.Data.SignedRenewalInfo, unixSecs)
			if err != nil {
				return VerifiedNotification{}, err
			}
			out.RenewalInfo = &ren
		}
	}
	if notePayload.AppData != nil && notePayload.AppData.SignedAppTransactionInfo != nil {
		appTx, err := v.VerifyAppTransactionAt(*notePayload.AppData.SignedAppTransactionInfo, unixSecs)
		if err != nil {
			return VerifiedNotification{}, err
		}
		out.AppTransaction = &appTx
	}

	return out, nil
}

type appClaims struct {
	bundleID    *string
	environment *string
	appAppleID  *int64
}

func extractAppClaims(fields map[string]jsontext.Value) (appClaims, error) {
	bundleID, err := optionalString(fields, "bundleId")
	if err != nil {
		return appClaims{}, ErrInvalidPayload
	}
	env, err := optionalString(fields, "environment")
	if err != nil {
		return appClaims{}, ErrInvalidPayload
	}
	appID, err := optionalInt64(fields, "appAppleId")
	if err != nil {
		return appClaims{}, ErrInvalidPayload
	}
	return appClaims{
		bundleID:    bundleID,
		environment: env,
		appAppleID:  appID,
	}, nil
}

func (v *Verifier) checkEnvironment(environment *string) error {
	if environment == nil {
		return ErrMissingEnvironment
	}
	parsed, err := ParseEnvironment(*environment)
	if err != nil {
		return err
	}
	if v.environment != parsed {
		return ErrEnvironmentMismatch
	}
	return nil
}

func (v *Verifier) checkIdentity(claims appClaims, requireAppID bool) error {
	if claims.bundleID == nil {
		return ErrMissingBundleID
	}
	if v.bundleID != *claims.bundleID {
		return ErrBundleIDMismatch
	}
	if err := v.checkEnvironment(claims.environment); err != nil {
		return err
	}
	if v.appAppleID != nil {
		if claims.appAppleID == nil {
			if requireAppID {
				return ErrMissingAppAppleID
			}
		} else if *v.appAppleID != *claims.appAppleID {
			return ErrAppAppleIDMismatch
		}
	}
	return nil
}

func (v *Verifier) authenticate(jws string, unixSecs uint64) ([]byte, error) {
	if v == nil || len(v.roots) == 0 {
		return nil, ErrInvalidTrustAnchors
	}
	if len(jws) > v.maxJWSBytes {
		return nil, ErrJWSTooLarge
	}
	for i := range len(jws) {
		b := jws[i]
		ok := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
		if !ok {
			return nil, ErrInvalidJWS
		}
	}

	lastDot := strings.LastIndexByte(jws, '.')
	if lastDot < 0 {
		return nil, ErrInvalidJWS
	}
	signingInput := jws[:lastDot]
	sigB64 := jws[lastDot+1:]
	headerB64, payloadB64, ok := strings.Cut(signingInput, ".")
	if !ok || headerB64 == "" || payloadB64 == "" || sigB64 == "" || strings.ContainsRune(payloadB64, '.') {
		return nil, ErrInvalidJWS
	}

	headerBytes, err := base64.RawURLEncoding.Strict().DecodeString(headerB64)
	if err != nil {
		return nil, ErrInvalidHeader
	}
	headerFields, err := parseStrictJSONObject(headerBytes)
	if err != nil {
		return nil, ErrInvalidHeader
	}

	alg, err := optionalString(headerFields, "alg")
	if err != nil {
		return nil, ErrInvalidHeader
	}
	if alg == nil || *alg != "ES256" {
		return nil, ErrUnsupportedAlgorithm
	}
	if _, hasCrit := headerFields["crit"]; hasCrit {
		return nil, ErrInvalidHeader
	}
	if _, hasB64 := headerFields["b64"]; hasB64 {
		return nil, ErrInvalidHeader
	}

	x5cRaw, hasX5C := nonNullField(headerFields, "x5c")
	if !hasX5C || x5cRaw.Kind() != '[' {
		return nil, ErrInvalidCertificateList
	}
	var x5cRawItems []jsontext.Value
	if err := jsonv2.Unmarshal(x5cRaw, &x5cRawItems); err != nil || len(x5cRawItems) != 3 {
		return nil, ErrInvalidCertificateList
	}
	var chain [3]string
	for i, item := range x5cRawItems {
		if item.Kind() != '"' {
			return nil, ErrInvalidCertificateList
		}
		if err := jsonv2.Unmarshal(item, &chain[i]); err != nil {
			return nil, ErrInvalidCertificateList
		}
	}

	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil || len(sigBytes) != 64 {
		return nil, ErrInvalidSignature
	}

	pubKey, err := verifyChain(chain, v.roots, unixSecs)
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256([]byte(signingInput))
	rInt := new(big.Int).SetBytes(sigBytes[:32])
	sInt := new(big.Int).SetBytes(sigBytes[32:])
	if !ecdsa.Verify(pubKey, digest[:], rInt, sInt) {
		return nil, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(payloadB64)
	if err != nil {
		return nil, ErrInvalidPayload
	}
	return payloadBytes, nil
}

func currentUnixSecs() (uint64, error) {
	unix := time.Now().UTC().Unix()
	if unix < 0 {
		return 0, ErrInvalidClock
	}
	return uint64(unix), nil
}

// parseStrictJSONObject decodes a JSON object according to RFC 7493 with exact
// case-sensitive keys, rejecting non-objects, invalid UTF-8, unpaired UTF-16
// surrogates, Unicode noncharacters (RFC 7493 §2.1) in any member name or
// string value (including ignored nested objects), duplicate keys anywhere in
// the document, and trailing tokens.
func parseStrictJSONObject(data []byte) (map[string]jsontext.Value, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return nil, ErrInvalidPayload
	}
	fields := make(map[string]jsontext.Value)
	for dec.PeekKind() != '}' {
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() != '"' {
			return nil, ErrInvalidPayload
		}
		key := keyTok.String()
		if containsUnicodeNoncharacter(key) {
			return nil, ErrInvalidPayload
		}
		val, err := dec.ReadValue()
		if err != nil {
			return nil, ErrInvalidPayload
		}
		if err := checkRFC7493Value(val); err != nil {
			return nil, ErrInvalidPayload
		}
		fields[key] = val.Clone()
	}
	endTok, err := dec.ReadToken()
	if err != nil || endTok.Kind() != '}' {
		return nil, ErrInvalidPayload
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidPayload
	}
	return fields, nil
}

// containsUnicodeNoncharacter reports whether s contains any Unicode
// noncharacter excluded by RFC 7493 §2.1 (U+FDD0..U+FDEF or U+xxFFFE/U+xxFFFF).
func containsUnicodeNoncharacter(s string) bool {
	for _, r := range s {
		if (r >= 0xFDD0 && r <= 0xFDEF) || (r&0xFFFE == 0xFFFE) {
			return true
		}
	}
	return false
}

// checkRFC7493Value walks every JSON token inside raw and rejects any member
// name or string value containing a Unicode noncharacter (literal or escaped).
func checkRFC7493Value(raw jsontext.Value) error {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if tok.Kind() == '"' && containsUnicodeNoncharacter(tok.String()) {
			return ErrInvalidPayload
		}
	}
}

func nonNullField(fields map[string]jsontext.Value, key string) (jsontext.Value, bool) {
	raw, ok := fields[key]
	if !ok || raw.Kind() == 'n' {
		return nil, false
	}
	return raw, true
}

func requiredString(fields map[string]jsontext.Value, key string) (string, error) {
	raw, ok := nonNullField(fields, key)
	if !ok || raw.Kind() != '"' {
		return "", ErrInvalidPayload
	}
	var out string
	if err := jsonv2.Unmarshal(raw, &out); err != nil {
		return "", ErrInvalidPayload
	}
	return out, nil
}

func optionalString(fields map[string]jsontext.Value, key string) (*string, error) {
	raw, ok := nonNullField(fields, key)
	if !ok {
		return nil, nil
	}
	if raw.Kind() != '"' {
		return nil, ErrInvalidPayload
	}
	var out string
	if err := jsonv2.Unmarshal(raw, &out); err != nil {
		return nil, ErrInvalidPayload
	}
	return &out, nil
}

func optionalInt64(fields map[string]jsontext.Value, key string) (*int64, error) {
	raw, ok := nonNullField(fields, key)
	if !ok {
		return nil, nil
	}
	if raw.Kind() != '0' {
		return nil, ErrInvalidPayload
	}
	out, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil {
		return nil, ErrInvalidPayload
	}
	return &out, nil
}

func optionalInt32(fields map[string]jsontext.Value, key string) (*int32, error) {
	raw, ok := nonNullField(fields, key)
	if !ok {
		return nil, nil
	}
	if raw.Kind() != '0' {
		return nil, ErrInvalidPayload
	}
	v, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 32)
	if err != nil {
		return nil, ErrInvalidPayload
	}
	out := int32(v)
	return &out, nil
}

func optionalBool(fields map[string]jsontext.Value, key string) (*bool, error) {
	raw, ok := nonNullField(fields, key)
	if !ok {
		return nil, nil
	}
	if raw.Kind() != 't' && raw.Kind() != 'f' {
		return nil, ErrInvalidPayload
	}
	var out bool
	if err := jsonv2.Unmarshal(raw, &out); err != nil {
		return nil, ErrInvalidPayload
	}
	return &out, nil
}

func optionalStringSlice(fields map[string]jsontext.Value, key string) ([]string, error) {
	raw, ok := nonNullField(fields, key)
	if !ok {
		return nil, nil
	}
	if raw.Kind() != '[' {
		return nil, ErrInvalidPayload
	}
	var rawItems []jsontext.Value
	if err := jsonv2.Unmarshal(raw, &rawItems); err != nil {
		return nil, ErrInvalidPayload
	}
	out := make([]string, len(rawItems))
	for i, item := range rawItems {
		if item.Kind() != '"' {
			return nil, ErrInvalidPayload
		}
		if err := jsonv2.Unmarshal(item, &out[i]); err != nil {
			return nil, ErrInvalidPayload
		}
	}
	return out, nil
}

func requiredEnvironment(fields map[string]jsontext.Value, key string) (Environment, error) {
	s, err := requiredString(fields, key)
	if err != nil {
		return "", ErrInvalidPayload
	}
	env, err := ParseEnvironment(s)
	if err != nil {
		return "", err
	}
	return env, nil
}

func decodeStoreKitTransaction(fields map[string]jsontext.Value) (StoreKitTransaction, error) {
	var tx StoreKitTransaction
	var err error
	if tx.TransactionID, err = requiredString(fields, "transactionId"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.OriginalTransactionID, err = requiredString(fields, "originalTransactionId"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.ProductID, err = requiredString(fields, "productId"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.BundleID, err = requiredString(fields, "bundleId"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.Environment, err = requiredEnvironment(fields, "environment"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.PurchaseDate, err = optionalInt64(fields, "purchaseDate"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.OriginalPurchaseDate, err = optionalInt64(fields, "originalPurchaseDate"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.ExpiresDate, err = optionalInt64(fields, "expiresDate"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.RevocationDate, err = optionalInt64(fields, "revocationDate"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.RevocationReason, err = optionalInt32(fields, "revocationReason"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.AppAccountToken, err = optionalString(fields, "appAccountToken"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.AppAppleID, err = optionalInt64(fields, "appAppleId"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.SignedDate, err = optionalInt64(fields, "signedDate"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.InAppOwnershipType, err = optionalString(fields, "inAppOwnershipType"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.TransactionType, err = optionalString(fields, "type"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.WebOrderLineItemID, err = optionalString(fields, "webOrderLineItemId"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.SubscriptionGroupIdentifier, err = optionalString(fields, "subscriptionGroupIdentifier"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.Storefront, err = optionalString(fields, "storefront"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.StorefrontID, err = optionalString(fields, "storefrontId"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.Currency, err = optionalString(fields, "currency"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.Price, err = optionalInt64(fields, "price"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.Quantity, err = optionalInt32(fields, "quantity"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.IsUpgraded, err = optionalBool(fields, "isUpgraded"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.OfferType, err = optionalInt32(fields, "offerType"); err != nil {
		return StoreKitTransaction{}, err
	}
	if tx.OfferIdentifier, err = optionalString(fields, "offerIdentifier"); err != nil {
		return StoreKitTransaction{}, err
	}
	return tx, nil
}

func decodeRenewalInfo(fields map[string]jsontext.Value) (RenewalInfo, error) {
	var r RenewalInfo
	var err error
	if r.OriginalTransactionID, err = requiredString(fields, "originalTransactionId"); err != nil {
		return RenewalInfo{}, err
	}
	if r.Environment, err = requiredEnvironment(fields, "environment"); err != nil {
		return RenewalInfo{}, err
	}
	if r.AutoRenewProductID, err = optionalString(fields, "autoRenewProductId"); err != nil {
		return RenewalInfo{}, err
	}
	if r.ProductID, err = optionalString(fields, "productId"); err != nil {
		return RenewalInfo{}, err
	}
	if r.AutoRenewStatus, err = optionalInt32(fields, "autoRenewStatus"); err != nil {
		return RenewalInfo{}, err
	}
	if r.ExpirationIntent, err = optionalInt32(fields, "expirationIntent"); err != nil {
		return RenewalInfo{}, err
	}
	if r.GracePeriodExpiresDate, err = optionalInt64(fields, "gracePeriodExpiresDate"); err != nil {
		return RenewalInfo{}, err
	}
	if r.IsInBillingRetryPeriod, err = optionalBool(fields, "isInBillingRetryPeriod"); err != nil {
		return RenewalInfo{}, err
	}
	if r.OfferIdentifier, err = optionalString(fields, "offerIdentifier"); err != nil {
		return RenewalInfo{}, err
	}
	if r.OfferType, err = optionalInt32(fields, "offerType"); err != nil {
		return RenewalInfo{}, err
	}
	if r.PriceIncreaseStatus, err = optionalInt32(fields, "priceIncreaseStatus"); err != nil {
		return RenewalInfo{}, err
	}
	if r.RecentSubscriptionStartDate, err = optionalInt64(fields, "recentSubscriptionStartDate"); err != nil {
		return RenewalInfo{}, err
	}
	if r.RenewalDate, err = optionalInt64(fields, "renewalDate"); err != nil {
		return RenewalInfo{}, err
	}
	if r.SignedDate, err = optionalInt64(fields, "signedDate"); err != nil {
		return RenewalInfo{}, err
	}
	if r.RenewalPrice, err = optionalInt64(fields, "renewalPrice"); err != nil {
		return RenewalInfo{}, err
	}
	if r.Currency, err = optionalString(fields, "currency"); err != nil {
		return RenewalInfo{}, err
	}
	if r.EligibleWinBackOfferIDs, err = optionalStringSlice(fields, "eligibleWinBackOfferIds"); err != nil {
		return RenewalInfo{}, err
	}
	return r, nil
}

func decodeAppTransaction(fields map[string]jsontext.Value) (AppTransaction, error) {
	var a AppTransaction
	var err error
	if a.BundleID, err = requiredString(fields, "bundleId"); err != nil {
		return AppTransaction{}, err
	}
	if a.ReceiptType, err = requiredEnvironment(fields, "receiptType"); err != nil {
		return AppTransaction{}, err
	}
	if a.AppAppleID, err = optionalInt64(fields, "appAppleId"); err != nil {
		return AppTransaction{}, err
	}
	if a.ApplicationVersion, err = optionalString(fields, "applicationVersion"); err != nil {
		return AppTransaction{}, err
	}
	if a.VersionExternalIdentifier, err = optionalInt64(fields, "versionExternalIdentifier"); err != nil {
		return AppTransaction{}, err
	}
	if a.OriginalPurchaseDate, err = optionalInt64(fields, "originalPurchaseDate"); err != nil {
		return AppTransaction{}, err
	}
	if a.OriginalApplicationVersion, err = optionalString(fields, "originalApplicationVersion"); err != nil {
		return AppTransaction{}, err
	}
	if a.DeviceVerification, err = optionalString(fields, "deviceVerification"); err != nil {
		return AppTransaction{}, err
	}
	if a.DeviceVerificationNonce, err = optionalString(fields, "deviceVerificationNonce"); err != nil {
		return AppTransaction{}, err
	}
	if a.PreorderDate, err = optionalInt64(fields, "preorderDate"); err != nil {
		return AppTransaction{}, err
	}
	if a.ReceiptCreationDate, err = optionalInt64(fields, "receiptCreationDate"); err != nil {
		return AppTransaction{}, err
	}
	if a.AppTransactionID, err = optionalString(fields, "appTransactionId"); err != nil {
		return AppTransaction{}, err
	}
	if a.OriginalPlatform, err = optionalString(fields, "originalPlatform"); err != nil {
		return AppTransaction{}, err
	}
	return a, nil
}

func decodeNotificationPayload(fields map[string]jsontext.Value) (ServerNotificationV2Payload, error) {
	var p ServerNotificationV2Payload
	var err error
	if p.NotificationType, err = requiredString(fields, "notificationType"); err != nil {
		return ServerNotificationV2Payload{}, err
	}
	if p.NotificationUUID, err = requiredString(fields, "notificationUUID"); err != nil {
		return ServerNotificationV2Payload{}, err
	}
	if p.Subtype, err = optionalString(fields, "subtype"); err != nil {
		return ServerNotificationV2Payload{}, err
	}
	if p.Version, err = optionalString(fields, "version"); err != nil {
		return ServerNotificationV2Payload{}, err
	}
	if p.SignedDate, err = optionalInt64(fields, "signedDate"); err != nil {
		return ServerNotificationV2Payload{}, err
	}

	if raw, ok := nonNullField(fields, "data"); ok {
		df, err := parseStrictJSONObject(raw)
		if err != nil {
			return ServerNotificationV2Payload{}, err
		}
		var d ServerNotificationData
		if d.BundleID, err = requiredString(df, "bundleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if d.Environment, err = requiredEnvironment(df, "environment"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if d.AppAppleID, err = optionalInt64(df, "appAppleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if d.BundleVersion, err = optionalString(df, "bundleVersion"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if d.Status, err = optionalInt32(df, "status"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if d.SignedTransactionInfo, err = optionalString(df, "signedTransactionInfo"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if d.SignedRenewalInfo, err = optionalString(df, "signedRenewalInfo"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		p.Data = &d
	}

	if raw, ok := nonNullField(fields, "summary"); ok {
		sf, err := parseStrictJSONObject(raw)
		if err != nil {
			return ServerNotificationV2Payload{}, err
		}
		var s ServerNotificationSummary
		if s.BundleID, err = requiredString(sf, "bundleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if s.Environment, err = requiredEnvironment(sf, "environment"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if s.AppAppleID, err = optionalInt64(sf, "appAppleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if s.RequestIdentifier, err = optionalString(sf, "requestIdentifier"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if s.ProductID, err = optionalString(sf, "productId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if s.StorefrontCountryCodes, err = optionalStringSlice(sf, "storefrontCountryCodes"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if s.SucceededCount, err = optionalInt64(sf, "succeededCount"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if s.FailedCount, err = optionalInt64(sf, "failedCount"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		p.Summary = &s
	}

	if raw, ok := nonNullField(fields, "appData"); ok {
		af, err := parseStrictJSONObject(raw)
		if err != nil {
			return ServerNotificationV2Payload{}, err
		}
		var a ServerNotificationAppData
		if a.BundleID, err = requiredString(af, "bundleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if a.Environment, err = requiredEnvironment(af, "environment"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if a.AppAppleID, err = optionalInt64(af, "appAppleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if a.SignedAppTransactionInfo, err = optionalString(af, "signedAppTransactionInfo"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		p.AppData = &a
	}

	if raw, ok := nonNullField(fields, "externalPurchaseToken"); ok {
		ef, err := parseStrictJSONObject(raw)
		if err != nil {
			return ServerNotificationV2Payload{}, err
		}
		var e ExternalPurchaseToken
		if e.ExternalPurchaseID, err = requiredString(ef, "externalPurchaseId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if e.BundleID, err = requiredString(ef, "bundleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if e.AppAppleID, err = optionalInt64(ef, "appAppleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if e.TokenCreationDate, err = optionalInt64(ef, "tokenCreationDate"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if e.TokenExpirationDate, err = optionalInt64(ef, "tokenExpirationDate"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if e.TokenType, err = optionalString(ef, "tokenType"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		p.ExternalPurchaseToken = &e
	}

	if raw, ok := nonNullField(fields, "unclaimInfo"); ok {
		uf, err := parseStrictJSONObject(raw)
		if err != nil {
			return ServerNotificationV2Payload{}, err
		}
		var u ServerNotificationUnclaimInfo
		if u.BundleID, err = requiredString(uf, "bundleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if u.Environment, err = requiredEnvironment(uf, "environment"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if u.AppAppleID, err = optionalInt64(uf, "appAppleId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if u.OriginalTransactionID, err = optionalString(uf, "originalTransactionId"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		if u.UnclaimSeatIDs, err = optionalStringSlice(uf, "unclaimSeatIds"); err != nil {
			return ServerNotificationV2Payload{}, err
		}
		p.UnclaimInfo = &u
	}

	return p, nil
}
