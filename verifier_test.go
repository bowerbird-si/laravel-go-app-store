package appstore_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
)

const (
	testNow       uint64 = 1_800_000_000
	testNowMs     int64  = 1_800_000_000_000
	testBundle    string = "com.example.app"
	testProduct   string = "com.example.subscription.monthly"
	testAppleID   int64  = 123456789
	testNotBefore uint64 = 1_577_836_800 // 2020-01-01T00:00:00Z
	testNotAfter  uint64 = 2_208_988_800 // 2040-01-01T00:00:00Z
)

var (
	oidLeafMarker         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	oidIntermediateMarker = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
	oidExtKeyUsage        = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidServerAuth         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidCodeSigning        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	oidEmailProtection    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
)

type chainConfig struct {
	rootNotBefore  time.Time
	rootNotAfter   time.Time
	interNotBefore time.Time
	interNotAfter  time.Time
	leafNotBefore  time.Time
	leafNotAfter   time.Time
	interMarker    bool
	leafMarker     bool
	interCA        bool
	leafCA         bool
	leafP384       bool
	leafDirectRoot bool
	leafEKU        *[]asn1.ObjectIdentifier // nil = omit EKU, non-nil empty slice = empty EKU extension
	interEKU       *[]asn1.ObjectIdentifier
	leafKeyUsage   *x509.KeyUsage
	interKeyUsage  *x509.KeyUsage
}

func defaultChainConfig() chainConfig {
	nb := time.Unix(int64(testNotBefore), 0).UTC()
	na := time.Unix(int64(testNotAfter), 0).UTC()
	leafKU := x509.KeyUsageDigitalSignature
	interKU := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	return chainConfig{
		rootNotBefore:  nb,
		rootNotAfter:   na,
		interNotBefore: nb,
		interNotAfter:  na,
		leafNotBefore:  nb,
		leafNotAfter:   na,
		interMarker:    true,
		leafMarker:     true,
		interCA:        true,
		leafCA:         false,
		leafKeyUsage:   &leafKU,
		interKeyUsage:  &interKU,
	}
}

type syntheticChain struct {
	root    []byte
	inter   []byte
	leaf    []byte
	leafKey *ecdsa.PrivateKey
}

func newSyntheticChain(t testing.TB, cfg chainConfig) syntheticChain {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen inter key: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	var altLeafKey *ecdsa.PrivateKey
	if cfg.leafP384 {
		altLeafKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("gen p384 leaf key: %v", err)
		}
	}

	rootTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example Test Root"},
		NotBefore:             cfg.rootNotBefore,
		NotAfter:              cfg.rootNotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}

	interTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Example Test Intermediate"},
		NotBefore:             cfg.interNotBefore,
		NotAfter:              cfg.interNotAfter,
		BasicConstraintsValid: true,
		IsCA:                  cfg.interCA,
	}
	if cfg.interKeyUsage != nil {
		interTpl.KeyUsage = *cfg.interKeyUsage
	}
	if cfg.interMarker {
		interTpl.ExtraExtensions = append(interTpl.ExtraExtensions, pkix.Extension{
			Id:    oidIntermediateMarker,
			Value: []byte{0x05, 0x00},
		})
	}
	if cfg.interEKU != nil {
		rawEKU, mErr := asn1.Marshal(*cfg.interEKU)
		if mErr != nil {
			t.Fatalf("marshal inter EKU: %v", mErr)
		}
		interTpl.ExtraExtensions = append(interTpl.ExtraExtensions, pkix.Extension{
			Id:    oidExtKeyUsage,
			Value: rawEKU,
		})
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create inter cert: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse inter cert: %v", err)
	}

	leafTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Example Test Leaf"},
		NotBefore:             cfg.leafNotBefore,
		NotAfter:              cfg.leafNotAfter,
		BasicConstraintsValid: true,
		IsCA:                  cfg.leafCA,
	}
	if cfg.leafKeyUsage != nil {
		leafTpl.KeyUsage = *cfg.leafKeyUsage
	}
	if cfg.leafMarker {
		leafTpl.ExtraExtensions = append(leafTpl.ExtraExtensions, pkix.Extension{
			Id:    oidLeafMarker,
			Value: []byte{0x05, 0x00},
		})
	}
	if cfg.leafEKU != nil {
		rawEKU, mErr := asn1.Marshal(*cfg.leafEKU)
		if mErr != nil {
			t.Fatalf("marshal leaf EKU: %v", mErr)
		}
		leafTpl.ExtraExtensions = append(leafTpl.ExtraExtensions, pkix.Extension{
			Id:    oidExtKeyUsage,
			Value: rawEKU,
		})
	}

	parentCert := interCert
	parentKey := interKey
	if cfg.leafDirectRoot {
		parentCert = rootCert
		parentKey = rootKey
	}
	leafPub := &leafKey.PublicKey
	if altLeafKey != nil {
		leafPub = &altLeafKey.PublicKey
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, parentCert, leafPub, parentKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	return syntheticChain{
		root:    rootDER,
		inter:   interDER,
		leaf:    leafDER,
		leafKey: leafKey,
	}
}

func (c syntheticChain) verifier(t testing.TB) *appstore.Verifier {
	t.Helper()
	v, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle,
		appstore.WithRootCertificatesDER([][]byte{c.root}),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func (c syntheticChain) header() map[string]any {
	return map[string]any{
		"alg": "ES256",
		"x5c": []string{
			base64.StdEncoding.EncodeToString(c.leaf),
			base64.StdEncoding.EncodeToString(c.inter),
			base64.StdEncoding.EncodeToString(c.root),
		},
	}
}

func (c syntheticChain) signJSON(t testing.TB, payload any) string {
	t.Helper()
	hdrBytes, err := json.Marshal(c.header())
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return c.signBytes(t, hdrBytes, payBytes)
}

func (c syntheticChain) signCustomHeader(t testing.TB, header any, payload any) string {
	t.Helper()
	hdrBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return c.signBytes(t, hdrBytes, payBytes)
}

func (c syntheticChain) signBytes(t testing.TB, header, payload []byte) string {
	t.Helper()
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, c.leafKey, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	var rawSig [64]byte
	r.FillBytes(rawSig[:32])
	s.FillBytes(rawSig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(rawSig[:])
}

func tamperSignature(t testing.TB, jws string) string {
	t.Helper()
	idx := strings.LastIndexByte(jws, '.')
	sig, err := base64.RawURLEncoding.DecodeString(jws[idx+1:])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	sig[0] ^= 1
	return jws[:idx+1] + base64.RawURLEncoding.EncodeToString(sig)
}

func sampleTransaction() map[string]any {
	return map[string]any{
		"transactionId":         "tx-001",
		"originalTransactionId": "original-001",
		"productId":             testProduct,
		"bundleId":              testBundle,
		"environment":           "Sandbox",
		"expiresDate":           testNowMs + 60_000,
		"signedDate":            testNowMs,
		"transactionReason":     "PURCHASE",
		"type":                  "Auto-Renewable Subscription",
	}
}

func sampleRenewal() map[string]any {
	return map[string]any{
		"originalTransactionId":   "original-001",
		"autoRenewProductId":      testProduct,
		"productId":               testProduct,
		"autoRenewStatus":         1,
		"environment":             "Sandbox",
		"renewalDate":             testNowMs + 60_000,
		"eligibleWinBackOfferIds": []string{"win-back-001"},
	}
}

func sampleNotification(txJWS, renJWS *string) map[string]any {
	data := map[string]any{
		"bundleId":    testBundle,
		"environment": "Sandbox",
	}
	if txJWS != nil {
		data["signedTransactionInfo"] = *txJWS
	}
	if renJWS != nil {
		data["signedRenewalInfo"] = *renJWS
	}
	return map[string]any{
		"notificationType": "DID_RENEW",
		"notificationUUID": "00000000-0000-4000-8000-000000000001",
		"version":          "2.0",
		"data":             data,
	}
}

func TestAppleRootFingerprintAndCertificateProfile(t *testing.T) {
	t.Parallel()

	der := appstore.AppleRootCAG3DER()
	if len(der) != 583 {
		t.Fatalf("AppleRootCAG3DER len = %d, want 583", len(der))
	}
	sum := sha256.Sum256(der)
	gotHash := hex.EncodeToString(sum[:])
	if gotHash != appstore.AppleRootCAG3SHA256 {
		t.Fatalf("AppleRootCAG3DER sha256 = %s, want %s", gotHash, appstore.AppleRootCAG3SHA256)
	}
	const wantAppleRootHash = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
	if gotHash != wantAppleRootHash {
		t.Fatalf("AppleRootCAG3DER sha256 = %s, want %s", gotHash, wantAppleRootHash)
	}

	// Mutating returned slice must not affect subsequent calls.
	der[0] ^= 0xff
	if bytes.Equal(der, appstore.AppleRootCAG3DER()) {
		t.Fatal("AppleRootCAG3DER returned mutable shared slice")
	}

	cert, err := x509.ParseCertificate(appstore.AppleRootCAG3DER())
	if err != nil {
		t.Fatalf("parse Apple Root CA - G3: %v", err)
	}
	if cert.Version != 3 || !cert.BasicConstraintsValid || !cert.IsCA {
		t.Fatalf("unexpected root cert profile: v=%d ca=%v", cert.Version, cert.IsCA)
	}

	if _, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle); err != nil {
		t.Fatalf("NewVerifier with default Apple Root CA - G3 failed: %v", err)
	}
}

func TestValidTransactionRenewalAndNestedNotification(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle,
		appstore.WithAdditionalRootDER(chain.root),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	txJWS := chain.signJSON(t, sampleTransaction())
	renJWS := chain.signJSON(t, sampleRenewal())
	noteJWS := chain.signJSON(t, sampleNotification(&txJWS, &renJWS))

	tx, err := verifier.VerifyTransactionAt(txJWS, testNow)
	if err != nil {
		t.Fatalf("VerifyTransactionAt: %v", err)
	}
	if tx.ProductID != testProduct || tx.TransactionType == nil || *tx.TransactionType != "Auto-Renewable Subscription" {
		t.Fatalf("unexpected tx: %+v", tx)
	}
	if _, err := verifier.VerifyTransaction(txJWS); err != nil {
		t.Fatalf("VerifyTransaction(now): %v", err)
	}

	ren, err := verifier.VerifyRenewalInfoAt(renJWS, testNow)
	if err != nil {
		t.Fatalf("VerifyRenewalInfoAt: %v", err)
	}
	if ren.AutoRenewStatus == nil || *ren.AutoRenewStatus != 1 || len(ren.EligibleWinBackOfferIDs) != 1 || ren.EligibleWinBackOfferIDs[0] != "win-back-001" {
		t.Fatalf("unexpected renewal: %+v", ren)
	}
	if _, err := verifier.VerifyRenewalInfo(renJWS); err != nil {
		t.Fatalf("VerifyRenewalInfo(now): %v", err)
	}

	note, err := verifier.VerifyNotificationAt(noteJWS, testNow)
	if err != nil {
		t.Fatalf("VerifyNotificationAt: %v", err)
	}
	if note.Payload.NotificationType != "DID_RENEW" ||
		note.Payload.NotificationUUID != "00000000-0000-4000-8000-000000000001" ||
		note.Transaction == nil || note.Transaction.TransactionID != tx.TransactionID ||
		note.RenewalInfo == nil || note.RenewalInfo.OriginalTransactionID != ren.OriginalTransactionID {
		t.Fatalf("unexpected verified notification: %+v", note)
	}
	if _, err := verifier.VerifyNotification(noteJWS); err != nil {
		t.Fatalf("VerifyNotification(now): %v", err)
	}
}

func TestSignedBytesAuthenticatedBeforeJSONDecoding(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier := chain.verifier(t)
	signed := chain.signJSON(t, sampleTransaction())
	parts := strings.Split(signed, ".")

	changedHdr := chain.header()
	changedHdr["typ"] = "JWT"
	changedHdrBytes, _ := json.Marshal(changedHdr)
	changedHdrB64 := base64.RawURLEncoding.EncodeToString(changedHdrBytes)
	changedPayloadB64 := base64.RawURLEncoding.EncodeToString([]byte("malformed JSON"))

	for _, tampered := range []string{
		changedHdrB64 + "." + parts[1] + "." + parts[2],
		parts[0] + "." + changedPayloadB64 + "." + parts[2],
		tamperSignature(t, signed),
	} {
		if _, err := verifier.VerifyTransactionAt(tampered, testNow); !errors.Is(err, appstore.ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	}

	hdrBytes, _ := json.Marshal(chain.header())
	signedInvalidJSON := chain.signBytes(t, hdrBytes, []byte("malformed JSON"))
	if _, err := verifier.VerifyTransactionAt(signedInvalidJSON, testNow); !errors.Is(err, appstore.ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload, got %v", err)
	}

	signedEmpty := chain.signBytes(t, hdrBytes, []byte("{}"))
	emptyParts := strings.Split(signedEmpty, ".")
	tamperedBadB64 := emptyParts[0] + ".A." + emptyParts[2]
	if _, err := verifier.VerifyTransactionAt(tamperedBadB64, testNow); !errors.Is(err, appstore.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature before base64 payload decode, got %v", err)
	}
}

func TestRejectsWrongSignatureLengthAndASN1ECDSASignature(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier := chain.verifier(t)
	jws := chain.signJSON(t, sampleTransaction())
	input := jws[:strings.LastIndexByte(jws, '.')]

	digest := sha256.Sum256([]byte(input))
	asn1Sig, err := ecdsa.SignASN1(rand.Reader, chain.leafKey, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}

	for _, badSig := range [][]byte{make([]byte, 63), make([]byte, 65), asn1Sig} {
		candidate := input + "." + base64.RawURLEncoding.EncodeToString(badSig)
		if _, err := verifier.VerifyTransactionAt(candidate, testNow); !errors.Is(err, appstore.ErrInvalidSignature) {
			t.Fatalf("sig len %d: expected ErrInvalidSignature, got %v", len(badSig), err)
		}
	}
}

func TestEnforcesCompactShapeAlphabetAndInclusiveCap(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	jws := chain.signJSON(t, sampleTransaction())
	verifier, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle,
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
		appstore.WithMaxJWSBytes(len(jws)),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := verifier.VerifyTransactionAt(jws, testNow); err != nil {
		t.Fatalf("exact JWS cap failed: %v", err)
	}
	if _, err := verifier.VerifyTransactionAt(jws+" ", testNow); !errors.Is(err, appstore.ErrJWSTooLarge) {
		t.Fatalf("expected ErrJWSTooLarge, got %v", err)
	}

	for _, malformed := range []string{
		"", "a.b", ".a.b", "a..b", "a.b.", "a.b.c.d", "a.b.c=",
		"a.b.+", "a.\x00.c", "a.\t.c", "a.\u0085.c", "a.b.c\n",
	} {
		if _, err := verifier.VerifyTransactionAt(malformed, testNow); !errors.Is(err, appstore.ErrInvalidJWS) {
			t.Fatalf("malformed %q: expected ErrInvalidJWS, got %v", malformed, err)
		}
	}
}

func TestRejectsUnsupportedAlgorithmsCriticalParamsAndDuplicateHeaderKeys(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier := chain.verifier(t)
	tx := sampleTransaction()

	for _, alg := range []any{"none", "RS256", "ES384", nil} {
		hdr := chain.header()
		if alg == nil {
			delete(hdr, "alg")
		} else {
			hdr["alg"] = alg
		}
		jws := chain.signCustomHeader(t, hdr, tx)
		if _, err := verifier.VerifyTransactionAt(jws, testNow); !errors.Is(err, appstore.ErrUnsupportedAlgorithm) {
			t.Fatalf("alg %v: expected ErrUnsupportedAlgorithm, got %v", alg, err)
		}
	}

	for _, kv := range []struct {
		k string
		v any
	}{
		{"crit", []string{"other"}},
		{"crit", nil},
		{"b64", false},
	} {
		hdr := chain.header()
		hdr[kv.k] = kv.v
		jws := chain.signCustomHeader(t, hdr, tx)
		if _, err := verifier.VerifyTransactionAt(jws, testNow); !errors.Is(err, appstore.ErrInvalidHeader) {
			t.Fatalf("header %s=%v: expected ErrInvalidHeader, got %v", kv.k, kv.v, err)
		}
	}

	arrayHdr := []any{"ES256", chain.header()["x5c"]}
	if _, err := verifier.VerifyTransactionAt(chain.signCustomHeader(t, arrayHdr, tx), testNow); !errors.Is(err, appstore.ErrInvalidHeader) {
		t.Fatalf("array header: expected ErrInvalidHeader, got %v", err)
	}

	// Duplicate "alg" key in protected header.
	hdrBytes, _ := json.Marshal(chain.header())
	dupHdr := strings.Replace(string(hdrBytes), "{", `{"alg":"none",`, 1)
	txBytes, _ := json.Marshal(tx)
	if _, err := verifier.VerifyTransactionAt(chain.signBytes(t, []byte(dupHdr), txBytes), testNow); !errors.Is(err, appstore.ErrInvalidHeader) {
		t.Fatalf("duplicate alg header: expected ErrInvalidHeader, got %v", err)
	}
}

func TestEnforcesExactX5CSizeStandardBase64AndSingleDER(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier := chain.verifier(t)
	tx := sampleTransaction()

	for _, count := range []int{0, 1, 2, 4} {
		list := make([]string, count)
		for i := range list {
			list[i] = "AA=="
		}
		hdr := map[string]any{"alg": "ES256", "x5c": list}
		if _, err := verifier.VerifyTransactionAt(chain.signCustomHeader(t, hdr, tx), testNow); !errors.Is(err, appstore.ErrInvalidCertificateList) {
			t.Fatalf("x5c len %d: expected ErrInvalidCertificateList, got %v", count, err)
		}
	}

	oversized := base64.StdEncoding.EncodeToString(make([]byte, 16*1024+1))
	for _, badLeaf := range []string{"", "AA_=", "AA\n==", oversized} {
		hdr := chain.header()
		x5c := hdr["x5c"].([]string)
		x5c[0] = badLeaf
		if _, err := verifier.VerifyTransactionAt(chain.signCustomHeader(t, hdr, tx), testNow); !errors.Is(err, appstore.ErrInvalidCertificateList) {
			t.Fatalf("bad leaf %q: expected ErrInvalidCertificateList, got %v", badLeaf[:min(len(badLeaf), 12)], err)
		}
	}

	// Trailing DER byte on leaf certificate must fail profile parsing.
	leafWithTrailing := append(append([]byte(nil), chain.leaf...), 0x00)
	hdr := chain.header()
	hdr["x5c"].([]string)[0] = base64.StdEncoding.EncodeToString(leafWithTrailing)
	if _, err := verifier.VerifyTransactionAt(chain.signCustomHeader(t, hdr, tx), testNow); !errors.Is(err, appstore.ErrInvalidCertificateProfile) {
		t.Fatalf("trailing DER byte on leaf: expected ErrInvalidCertificateProfile, got %v", err)
	}
}

func TestRejectsUnpinnedSubstitutedRootAndUnusedIntermediate(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier := chain.verifier(t)
	other := newSyntheticChain(t, defaultChainConfig())

	if _, err := verifier.VerifyTransactionAt(other.signJSON(t, sampleTransaction()), testNow); !errors.Is(err, appstore.ErrUntrustedRoot) {
		t.Fatalf("unpinned root: expected ErrUntrustedRoot, got %v", err)
	}

	hdr := other.header()
	hdr["x5c"].([]string)[2] = base64.StdEncoding.EncodeToString(chain.root)
	if _, err := verifier.VerifyTransactionAt(other.signCustomHeader(t, hdr, sampleTransaction()), testNow); !errors.Is(err, appstore.ErrInvalidCertificateChain) {
		t.Fatalf("substituted root: expected ErrInvalidCertificateChain, got %v", err)
	}

	cfg := defaultChainConfig()
	cfg.leafDirectRoot = true
	direct := newSyntheticChain(t, cfg)
	if _, err := direct.verifier(t).VerifyTransactionAt(direct.signJSON(t, sampleTransaction()), testNow); !errors.Is(err, appstore.ErrInvalidCertificateChain) {
		t.Fatalf("direct leaf-to-root bypass: expected ErrInvalidCertificateChain, got %v", err)
	}
}

func TestEnforcesAppleMarkersCAConstraintsP256AndKeyUsage(t *testing.T) {
	t.Parallel()

	badLeafKU := x509.KeyUsageKeyEncipherment
	badInterKU := x509.KeyUsageCRLSign

	configs := []chainConfig{
		func() chainConfig { c := defaultChainConfig(); c.leafMarker = false; return c }(),
		func() chainConfig { c := defaultChainConfig(); c.interMarker = false; return c }(),
		func() chainConfig { c := defaultChainConfig(); c.leafCA = true; return c }(),
		func() chainConfig { c := defaultChainConfig(); c.interCA = false; return c }(),
		func() chainConfig { c := defaultChainConfig(); c.leafP384 = true; return c }(),
		func() chainConfig { c := defaultChainConfig(); c.leafKeyUsage = &badLeafKU; return c }(),
		func() chainConfig { c := defaultChainConfig(); c.interKeyUsage = &badInterKU; return c }(),
	}
	for i, cfg := range configs {
		chain := newSyntheticChain(t, cfg)
		if _, err := chain.verifier(t).VerifyTransactionAt(chain.signJSON(t, sampleTransaction()), testNow); !errors.Is(err, appstore.ErrInvalidCertificateProfile) {
			t.Fatalf("case %d: expected ErrInvalidCertificateProfile, got %v", i, err)
		}
	}
}

func TestPermitsAbsentOrCodeSigningEKUAndRejectsUnrelatedOrEmptyEKU(t *testing.T) {
	t.Parallel()

	codeSign := []asn1.ObjectIdentifier{oidCodeSigning}
	serverAndCode := []asn1.ObjectIdentifier{oidServerAuth, oidCodeSigning}
	serverOnly := []asn1.ObjectIdentifier{oidServerAuth}
	emailOnly := []asn1.ObjectIdentifier{oidEmailProtection}
	emptyEKU := []asn1.ObjectIdentifier{}

	cases := []struct {
		eku      *[]asn1.ObjectIdentifier
		accepted bool
	}{
		{nil, true},
		{&codeSign, true},
		{&serverAndCode, true},
		{&serverOnly, false},
		{&emailOnly, false},
		{&emptyEKU, false},
	}
	for i, tc := range cases {
		cfg := defaultChainConfig()
		cfg.leafEKU = tc.eku
		chain := newSyntheticChain(t, cfg)
		_, err := chain.verifier(t).VerifyTransactionAt(chain.signJSON(t, sampleTransaction()), testNow)
		if tc.accepted && err != nil {
			t.Fatalf("case %d: expected ok, got %v", i, err)
		}
		if !tc.accepted && !errors.Is(err, appstore.ErrInvalidCertificateChain) {
			t.Fatalf("case %d: expected ErrInvalidCertificateChain, got %v", i, err)
		}
	}

	// Intermediate with unrelated EKU must also be rejected.
	cfg := defaultChainConfig()
	cfg.interEKU = &serverOnly
	chain := newSyntheticChain(t, cfg)
	if _, err := chain.verifier(t).VerifyTransactionAt(chain.signJSON(t, sampleTransaction()), testNow); !errors.Is(err, appstore.ErrInvalidCertificateChain) {
		t.Fatalf("intermediate unrelated EKU: expected ErrInvalidCertificateChain, got %v", err)
	}
}

func TestValidatesCertificateValidityAtInclusiveBounds(t *testing.T) {
	t.Parallel()

	expNB := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	expNA := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	futNB := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	futNA := time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)

	configs := []chainConfig{
		func() chainConfig {
			c := defaultChainConfig()
			c.leafNotBefore, c.leafNotAfter = expNB, expNA
			return c
		}(),
		func() chainConfig {
			c := defaultChainConfig()
			c.interNotBefore, c.interNotAfter = expNB, expNA
			return c
		}(),
		func() chainConfig {
			c := defaultChainConfig()
			c.rootNotBefore, c.rootNotAfter = expNB, expNA
			return c
		}(),
		func() chainConfig {
			c := defaultChainConfig()
			c.leafNotBefore, c.leafNotAfter = futNB, futNA
			return c
		}(),
		func() chainConfig {
			c := defaultChainConfig()
			c.interNotBefore, c.interNotAfter = futNB, futNA
			return c
		}(),
		func() chainConfig {
			c := defaultChainConfig()
			c.rootNotBefore, c.rootNotAfter = futNB, futNA
			return c
		}(),
	}
	for i, cfg := range configs {
		chain := newSyntheticChain(t, cfg)
		tx := sampleTransaction()
		tx["signedDate"] = int64(1_650_000_000_000)
		if _, err := chain.verifier(t).VerifyTransactionAt(chain.signJSON(t, tx), testNow); !errors.Is(err, appstore.ErrInvalidCertificateChain) {
			t.Fatalf("time case %d: expected ErrInvalidCertificateChain, got %v", i, err)
		}
	}

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier := chain.verifier(t)
	signed := chain.signJSON(t, sampleTransaction())
	if _, err := verifier.VerifyTransactionAt(signed, testNotBefore); err != nil {
		t.Fatalf("inclusive NotBefore failed: %v", err)
	}
	if _, err := verifier.VerifyTransactionAt(signed, testNotAfter); err != nil {
		t.Fatalf("inclusive NotAfter failed: %v", err)
	}
	for _, ts := range []uint64{testNotBefore - 1, testNotAfter + 1, math.MaxUint64} {
		if _, err := verifier.VerifyTransactionAt(signed, ts); !errors.Is(err, appstore.ErrInvalidCertificateChain) {
			t.Fatalf("ts %d: expected ErrInvalidCertificateChain, got %v", ts, err)
		}
	}
}

func TestNewVerifierRejectsInvalidSettings(t *testing.T) {
	t.Parallel()

	for _, bundle := range []string{"", " com.example.app", "com.example.app ", "com.\u00a0app", "com.\x00app"} {
		if _, err := appstore.NewVerifier(appstore.EnvironmentSandbox, bundle); !errors.Is(err, appstore.ErrInvalidBundleID) {
			t.Fatalf("bundle %q: expected ErrInvalidBundleID, got %v", bundle, err)
		}
	}
	if _, err := appstore.NewVerifier(appstore.EnvironmentProduction, testBundle); !errors.Is(err, appstore.ErrMissingAppAppleID) {
		t.Fatalf("production without appAppleId: got %v", err)
	}
	if _, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle, appstore.WithAppAppleID(0)); !errors.Is(err, appstore.ErrInvalidAppAppleID) {
		t.Fatalf("appAppleId=0: got %v", err)
	}
	for _, capBytes := range []int{0, appstore.MaxAllowedJWSBytes + 1} {
		if _, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle, appstore.WithMaxJWSBytes(capBytes)); !errors.Is(err, appstore.ErrInvalidJWSLimit) {
			t.Fatalf("cap %d: got %v", capBytes, err)
		}
	}
	rootTrailing := append(appstore.AppleRootCAG3DER(), 0x00)
	for _, roots := range [][][]byte{nil, {}, {{0}}, {rootTrailing}} {
		if _, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle, appstore.WithRootCertificatesDER(roots)); !errors.Is(err, appstore.ErrInvalidTrustAnchors) {
			t.Fatalf("invalid roots: got %v", err)
		}
	}
}

func TestValidatesTransactionRenewalAndAllFiveNotificationContainers(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	sandbox := chain.verifier(t)
	production, err := appstore.NewVerifier(appstore.EnvironmentProduction, testBundle,
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
		appstore.WithAppAppleID(testAppleID),
	)
	if err != nil {
		t.Fatalf("production verifier: %v", err)
	}

	if _, err := appstore.ParseEnvironment("Xcode"); !errors.Is(err, appstore.ErrUnsupportedEnvironment) {
		t.Fatalf("Xcode env: got %v", err)
	}

	// Transaction claim checks.
	for _, tc := range []struct {
		field string
		val   any
		want  error
	}{
		{"bundleId", "com.example.other", appstore.ErrBundleIDMismatch},
		{"bundleId", nil, appstore.ErrMissingBundleID},
		{"environment", "Production", appstore.ErrEnvironmentMismatch},
		{"environment", "Xcode", appstore.ErrUnsupportedEnvironment},
		{"environment", nil, appstore.ErrMissingEnvironment},
	} {
		tx := sampleTransaction()
		tx[tc.field] = tc.val
		if _, err := sandbox.VerifyTransactionAt(chain.signJSON(t, tx), testNow); !errors.Is(err, tc.want) {
			t.Fatalf("tx %s=%v: got %v, want %v", tc.field, tc.val, err, tc.want)
		}
	}

	tx := sampleTransaction()
	tx["environment"] = "Production"
	if _, err := production.VerifyTransactionAt(chain.signJSON(t, tx), testNow); err != nil {
		t.Fatalf("prod tx without appAppleId failed: %v", err)
	}
	tx["appAppleId"] = testAppleID + 1
	if _, err := production.VerifyTransactionAt(chain.signJSON(t, tx), testNow); !errors.Is(err, appstore.ErrAppAppleIDMismatch) {
		t.Fatalf("prod tx wrong appAppleId: got %v", err)
	}
	tx["appAppleId"] = testAppleID
	if _, err := production.VerifyTransactionAt(chain.signJSON(t, tx), testNow); err != nil {
		t.Fatalf("prod tx matching appAppleId failed: %v", err)
	}

	// Renewal claim checks.
	for _, tc := range []struct {
		val  any
		want error
	}{
		{"Production", appstore.ErrEnvironmentMismatch},
		{"Xcode", appstore.ErrUnsupportedEnvironment},
		{nil, appstore.ErrMissingEnvironment},
	} {
		ren := sampleRenewal()
		ren["environment"] = tc.val
		if _, err := sandbox.VerifyRenewalInfoAt(chain.signJSON(t, ren), testNow); !errors.Is(err, tc.want) {
			t.Fatalf("renewal env=%v: got %v, want %v", tc.val, err, tc.want)
		}
	}

	// Missing container & multiple containers.
	emptyNote := sampleNotification(nil, nil)
	emptyNote["data"] = nil
	if _, err := sandbox.VerifyNotificationAt(chain.signJSON(t, emptyNote), testNow); !errors.Is(err, appstore.ErrMissingNotificationIdentity) {
		t.Fatalf("missing container: got %v", err)
	}

	both := sampleNotification(nil, nil)
	both["summary"] = map[string]any{"bundleId": testBundle, "environment": "Sandbox"}
	if _, err := sandbox.VerifyNotificationAt(chain.signJSON(t, both), testNow); !errors.Is(err, appstore.ErrMultipleNotificationContainers) {
		t.Fatalf("data+summary: got %v", err)
	}

	// Summary container.
	summaryNote := sampleNotification(nil, nil)
	summaryNote["data"] = nil
	summaryNote["summary"] = map[string]any{"bundleId": testBundle, "environment": "Production"}
	if _, err := production.VerifyNotificationAt(chain.signJSON(t, summaryNote), testNow); !errors.Is(err, appstore.ErrMissingAppAppleID) {
		t.Fatalf("summary missing appAppleId: got %v", err)
	}
	summaryNote["summary"].(map[string]any)["appAppleId"] = testAppleID
	if _, err := production.VerifyNotificationAt(chain.signJSON(t, summaryNote), testNow); err != nil {
		t.Fatalf("valid summary failed: %v", err)
	}

	// appData container + nested signedAppTransactionInfo.
	appTxPayload := map[string]any{
		"bundleId":                   testBundle,
		"receiptType":                "Production",
		"appAppleId":                 testAppleID,
		"applicationVersion":         "2.1.0",
		"originalApplicationVersion": "1.0.0",
		"appTransactionId":           "app-tx-100",
	}
	signedAppTx := chain.signJSON(t, appTxPayload)
	appDataNote := map[string]any{
		"notificationType": "RESCIND_CONSENT",
		"notificationUUID": "00000000-0000-4000-8000-000000000003",
		"appData": map[string]any{
			"bundleId":                 testBundle,
			"environment":              "Production",
			"appAppleId":               testAppleID,
			"signedAppTransactionInfo": signedAppTx,
		},
	}
	verifiedAppData, err := production.VerifyNotificationAt(chain.signJSON(t, appDataNote), testNow)
	if err != nil || verifiedAppData.AppTransaction == nil || *verifiedAppData.AppTransaction.AppTransactionID != "app-tx-100" {
		t.Fatalf("appData notification failed: %+v, err=%v", verifiedAppData, err)
	}
	badAppDataNote := map[string]any{
		"notificationType": "RESCIND_CONSENT",
		"notificationUUID": "00000000-0000-4000-8000-000000000004",
		"appData": map[string]any{
			"bundleId":                 testBundle,
			"environment":              "Production",
			"appAppleId":               testAppleID,
			"signedAppTransactionInfo": tamperSignature(t, signedAppTx),
		},
	}
	if _, err := production.VerifyNotificationAt(chain.signJSON(t, badAppDataNote), testNow); !errors.Is(err, appstore.ErrInvalidSignature) {
		t.Fatalf("tampered nested appTransaction: got %v", err)
	}

	// externalPurchaseToken container.
	sandboxExt := map[string]any{
		"notificationType": "EXTERNAL_PURCHASE_TOKEN",
		"notificationUUID": "00000000-0000-4000-8000-000000000006",
		"externalPurchaseToken": map[string]any{
			"externalPurchaseId": "SANDBOX_ext_001",
			"bundleId":           testBundle,
			"appAppleId":         testAppleID,
			"tokenCreationDate":  testNowMs,
		},
	}
	signedSandboxExt := chain.signJSON(t, sandboxExt)
	if vExt, err := sandbox.VerifyNotificationAt(signedSandboxExt, testNow); err != nil || vExt.Payload.ExternalPurchaseToken == nil {
		t.Fatalf("sandbox externalPurchaseToken failed: %v", err)
	}
	if _, err := production.VerifyNotificationAt(signedSandboxExt, testNow); !errors.Is(err, appstore.ErrEnvironmentMismatch) {
		t.Fatalf("sandbox externalPurchaseToken in prod: got %v", err)
	}
	emptyExt := map[string]any{
		"notificationType": "EXTERNAL_PURCHASE_TOKEN",
		"notificationUUID": "00000000-0000-4000-8000-000000000008",
		"externalPurchaseToken": map[string]any{
			"externalPurchaseId": "",
			"bundleId":           testBundle,
			"appAppleId":         testAppleID,
		},
	}
	if _, err := production.VerifyNotificationAt(chain.signJSON(t, emptyExt), testNow); !errors.Is(err, appstore.ErrInvalidPayload) {
		t.Fatalf("empty externalPurchaseId: got %v", err)
	}

	// unclaimInfo container.
	unclaimNote := map[string]any{
		"notificationType": "UNCLAIM_SEATS",
		"notificationUUID": "00000000-0000-4000-8000-000000000009",
		"unclaimInfo": map[string]any{
			"bundleId":              testBundle,
			"environment":           "Production",
			"appAppleId":            testAppleID,
			"originalTransactionId": "10001",
			"unclaimSeatIds":        []string{"seat-1", "seat-2"},
		},
	}
	signedUnclaim := chain.signJSON(t, unclaimNote)
	if vu, err := production.VerifyNotificationAt(signedUnclaim, testNow); err != nil || vu.Payload.UnclaimInfo == nil || len(vu.Payload.UnclaimInfo.UnclaimSeatIDs) != 2 {
		t.Fatalf("unclaimInfo failed: %+v, err=%v", vu, err)
	}
	if _, err := sandbox.VerifyNotificationAt(signedUnclaim, testNow); !errors.Is(err, appstore.ErrEnvironmentMismatch) {
		t.Fatalf("prod unclaimInfo in sandbox: got %v", err)
	}
}

func TestRejectsInvalidNestedSignaturesClaimsAndCertificates(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	verifier := chain.verifier(t)
	goodTx := chain.signJSON(t, sampleTransaction())
	goodRen := chain.signJSON(t, sampleRenewal())
	badTx := tamperSignature(t, goodTx)
	badRen := tamperSignature(t, goodRen)

	txOther := sampleTransaction()
	txOther["bundleId"] = "com.example.other"
	foreignTx := chain.signJSON(t, txOther)

	txProd := sampleTransaction()
	txProd["environment"] = "Production"
	prodTx := chain.signJSON(t, txProd)

	renProd := sampleRenewal()
	renProd["environment"] = "Production"
	prodRen := chain.signJSON(t, renProd)

	for _, tc := range []struct {
		tx, ren string
		want    error
	}{
		{badTx, goodRen, appstore.ErrInvalidSignature},
		{goodTx, badRen, appstore.ErrInvalidSignature},
		{foreignTx, goodRen, appstore.ErrBundleIDMismatch},
		{prodTx, goodRen, appstore.ErrEnvironmentMismatch},
		{goodTx, prodRen, appstore.ErrEnvironmentMismatch},
	} {
		note := sampleNotification(&tc.tx, &tc.ren)
		if _, err := verifier.VerifyNotificationAt(chain.signJSON(t, note), testNow); !errors.Is(err, tc.want) {
			t.Fatalf("nested check: got %v, want %v", err, tc.want)
		}
	}

	expCfg := defaultChainConfig()
	expCfg.leafNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	expCfg.leafNotAfter = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	expiredChain := newSyntheticChain(t, expCfg)
	dualVerifier, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle,
		appstore.WithRootCertificatesDER([][]byte{chain.root, expiredChain.root}),
	)
	if err != nil {
		t.Fatalf("dualVerifier: %v", err)
	}
	expiredTx := expiredChain.signJSON(t, sampleTransaction())
	if _, err := dualVerifier.VerifyNotificationAt(chain.signJSON(t, sampleNotification(&expiredTx, nil)), testNow); !errors.Is(err, appstore.ErrInvalidCertificateChain) {
		t.Fatalf("nested expired leaf: got %v", err)
	}
}

func TestProductTierMapAndEntitlementStatus(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t, defaultChainConfig())
	tx, err := chain.verifier(t).VerifyTransactionAt(chain.signJSON(t, sampleTransaction()), testNow)
	if err != nil {
		t.Fatalf("verify tx: %v", err)
	}

	tiers := appstore.NewProductTierMap()
	if _, ok := tiers.ResolveTransaction(tx, testNowMs); ok {
		t.Fatal("empty map should not resolve")
	}
	if _, replaced := tiers.Insert(testProduct, "subscriber"); replaced {
		t.Fatal("first insert should report replaced=false")
	}
	if tx.EntitlementStatus(testNowMs) != appstore.EntitlementActive {
		t.Fatalf("expected Active, got %v", tx.EntitlementStatus(testNowMs))
	}
	if tier, ok := tiers.ResolveTransaction(tx, testNowMs); !ok || tier != "subscriber" {
		t.Fatalf("got (%q, %v), want subscriber", tier, ok)
	}

	exp := testNowMs
	tx.ExpiresDate = &exp
	if tx.EntitlementStatus(testNowMs) != appstore.EntitlementExpired {
		t.Fatalf("expected Expired at boundary, got %v", tx.EntitlementStatus(testNowMs))
	}
	if _, ok := tiers.ResolveTransaction(tx, testNowMs); ok {
		t.Fatal("expired tx without default should not resolve")
	}
	withDefault := tiers.WithDefaultTier("basic")
	if tier, ok := withDefault.ResolveTransaction(tx, testNowMs); !ok || tier != "basic" {
		t.Fatalf("expired tx with default: got (%q, %v)", tier, ok)
	}

	rev := testNowMs + 1
	tx.RevocationDate = &rev
	if tx.EntitlementStatus(testNowMs) != appstore.EntitlementRevoked {
		t.Fatalf("expected Revoked precedence, got %v", tx.EntitlementStatus(testNowMs))
	}
	if tier, ok := withDefault.ResolveTransaction(tx, testNowMs); !ok || tier != "basic" {
		t.Fatalf("revoked tx with default: got (%q, %v)", tier, ok)
	}

	tx.RevocationDate = nil
	tx.ExpiresDate = nil
	tx.ProductID = "com.example.unmapped"
	if tx.EntitlementStatus(testNowMs) != appstore.EntitlementActive {
		t.Fatalf("expected Active for non-expiring tx, got %v", tx.EntitlementStatus(testNowMs))
	}
	if tier, ok := withDefault.ResolveTransaction(tx, testNowMs); !ok || tier != "basic" {
		t.Fatalf("unmapped product with default: got (%q, %v)", tier, ok)
	}
}

func TestParseNotificationEnvelope(t *testing.T) {
	t.Parallel()

	got, err := appstore.ParseNotificationEnvelope([]byte(`{"signedPayload":"a.b.c"}`))
	if err != nil || got != "a.b.c" {
		t.Fatalf("valid envelope: got (%q, %v)", got, err)
	}
	for _, invalid := range []string{
		`{`,
		`{}`,
		`{"signedPayload":""}`,
		`{"signedPayload":null}`,
		`{"signedPayload":3}`,
		`{"signedPayload":"x","signedPayload":"y"}`,
		`{"SIGNEDPAYLOAD":"x"}`,
		`["jws"]`,
		`{"signedPayload":"x"} trailing`,
		`{"extra":1,"extra":2,"signedPayload":"x"}`,
	} {
		if _, err := appstore.ParseNotificationEnvelope([]byte(invalid)); !errors.Is(err, appstore.ErrInvalidEnvelope) {
			t.Fatalf("envelope %s: expected ErrInvalidEnvelope, got %v", invalid, err)
		}
	}
}

func TestNilZeroVerifierFormattingAndStrictArrays(t *testing.T) {
	t.Parallel()

	var nilVerifier *appstore.Verifier
	if _, err := nilVerifier.VerifyTransactionAt("a.b.c", testNow); !errors.Is(err, appstore.ErrInvalidTrustAnchors) {
		t.Fatalf("nil verifier: got %v, want ErrInvalidTrustAnchors", err)
	}
	var zeroVerifier appstore.Verifier
	if _, err := zeroVerifier.VerifyNotificationAt("a.b.c", testNow); !errors.Is(err, appstore.ErrInvalidTrustAnchors) {
		t.Fatalf("zero verifier: got %v, want ErrInvalidTrustAnchors", err)
	}

	chain := newSyntheticChain(t, defaultChainConfig())
	v, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	for _, rendered := range []string{
		v.String(),
		(*v).String(),
		fmt.Sprintf("%#v", v),
		fmt.Sprintf("%#v", *v),
		fmt.Sprintf("%+v", *v),
		v.LogValue().String(),
		(*v).LogValue().String(),
	} {
		if !strings.Contains(rendered, "appstore.Verifier{") || !strings.Contains(rendered, "PinnedRoots:1") {
			t.Fatalf("unexpected formatted verifier: %q", rendered)
		}
	}
	if textBytes, err := (*v).MarshalText(); err != nil || !strings.Contains(string(textBytes), "PinnedRoots:1") {
		t.Fatalf("MarshalText: got (%q, %v)", string(textBytes), err)
	}
	if jsonBytes, err := json.Marshal(*v); err != nil || !strings.Contains(string(jsonBytes), "PinnedRoots:1") {
		t.Fatalf("MarshalJSON: got (%q, %v)", string(jsonBytes), err)
	}
	vSandbox, err := appstore.NewVerifier(appstore.EnvironmentSandbox, testBundle, appstore.WithRootCertificatesDER([][]byte{chain.root}))
	if err != nil {
		t.Fatalf("NewVerifier sandbox: %v", err)
	}
	if jsonBytes, err := vSandbox.MarshalJSON(); err != nil || !strings.Contains(string(jsonBytes), `\u003cnone\u003e`) {
		t.Fatalf("MarshalJSON HTML escaping: got (%q, %v)", string(jsonBytes), err)
	}

	// Reject null inside x5c array.
	badX5C := chain.signBytes(t,
		[]byte(`{"alg":"ES256","x5c":[null,"`+base64.StdEncoding.EncodeToString(chain.inter)+`","`+base64.StdEncoding.EncodeToString(chain.root)+`"]}`),
		[]byte(`{"transactionId":"1","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production"}`),
	)
	if _, err := v.VerifyTransactionAt(badX5C, testNow); !errors.Is(err, appstore.ErrInvalidCertificateList) {
		t.Fatalf("null in x5c: got %v, want ErrInvalidCertificateList", err)
	}

	// Reject null inside string array fields (eligibleWinBackOfferIds).
	nullArrayRenewal := chain.signJSON(t, map[string]any{
		"originalTransactionId":   "orig-1",
		"environment":             "Production",
		"eligibleWinBackOfferIds": []any{"offer-1", nil},
	})
	if _, err := v.VerifyRenewalInfoAt(nullArrayRenewal, testNow); !errors.Is(err, appstore.ErrInvalidPayload) {
		t.Fatalf("null in string array: got %v, want ErrInvalidPayload", err)
	}

	// Reject root CA whose KeyUsage lacks CertSign.
	badRootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	badRootTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(999),
		Subject:               pkix.Name{CommonName: "Test Non-CertSign Root"},
		NotBefore:             time.Unix(int64(testNow)-3600, 0).UTC(),
		NotAfter:              time.Unix(int64(testNow)+3600, 0).UTC(),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	badRootDER, err := x509.CreateCertificate(rand.Reader, badRootTpl, badRootTpl, &badRootKey.PublicKey, badRootKey)
	if err != nil {
		t.Fatalf("create bad root: %v", err)
	}
	if _, err := appstore.NewVerifier(
		appstore.EnvironmentSandbox,
		testBundle,
		appstore.WithRootCertificatesDER([][]byte{badRootDER}),
	); !errors.Is(err, appstore.ErrInvalidTrustAnchors) {
		t.Fatalf("root without KeyUsageCertSign: got %v, want ErrInvalidTrustAnchors", err)
	}
}

func TestStrictJSONUnicodeDuplicatesAliasesSupersededAndCustomRootEKU(t *testing.T) {
	t.Parallel()

	// 1. Envelope case-folded aliases (both orders), malformed UTF-8, unpaired surrogates, nested duplicates.
	for _, badEnv := range [][]byte{
		[]byte(`{"signedPayload":"a.b.c","SIGNEDPAYLOAD":"x.y.z"}`),
		[]byte(`{"SIGNEDPAYLOAD":"x.y.z","signedPayload":"a.b.c"}`),
		[]byte(`{"signedPayload":"a.b.c","signedpayload":"x.y.z"}`),
		[]byte(`{"signedPayload":"a.b.c","extra":{"k":1,"k":2}}`),
		[]byte(`{"signedPayload":"\uD800"}`),
		[]byte("{\"signedPayload\":\"a\xffb\"}"),
		[]byte(`{"signedPayload":"a.b.c","extra":"\uFDD0"}`),
		[]byte(`{"signedPayload":"a.b.c","extra":"\uFFFF"}`),
		[]byte(`{"signedPayload":"a.b.c","extra":{"\uFDD0":"v"}}`),
		[]byte("{\"signedPayload\":\"a.b.c\",\"extra\":\"\xef\xb7\x90\"}"),
		[]byte(`{"signedPayload":"a.b.c","extra":"\uD83F\uDFFE"}`),
	} {
		if _, err := appstore.ParseNotificationEnvelope(badEnv); !errors.Is(err, appstore.ErrInvalidEnvelope) {
			t.Fatalf("envelope %q: got %v, want ErrInvalidEnvelope", string(badEnv), err)
		}
	}

	// 2. Authenticated payload & header strict Unicode + recursive duplicate-key checks.
	chain := newSyntheticChain(t, defaultChainConfig())
	v := chain.verifier(t)
	hdrBytes, err := json.Marshal(chain.header())
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	for name, badPayload := range map[string][]byte{
		"invalid-utf8":          []byte("{\"transactionId\":\"tx-\xff\",\"originalTransactionId\":\"1\",\"productId\":\"p\",\"bundleId\":\"com.example.app\",\"environment\":\"Production\"}"),
		"unpaired-surrogate":    []byte(`{"transactionId":"\uD800","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production"}`),
		"nested-dup-key":        []byte(`{"transactionId":"1","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production","ignored":{"a":1,"a":2}}`),
		"escaped-nonchar-value": []byte(`{"transactionId":"1","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production","ignored":"\uFDD0"}`),
		"escaped-nonchar-key":   []byte(`{"transactionId":"1","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production","ignored":{"\uFFFF":1}}`),
		"literal-nonchar-value": []byte("{\"transactionId\":\"1\",\"originalTransactionId\":\"1\",\"productId\":\"p\",\"bundleId\":\"com.example.app\",\"environment\":\"Production\",\"ignored\":\"\xef\xbf\xbf\"}"),
		"supplementary-nonchar": []byte(`{"transactionId":"1","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production","ignored":"\uD83F\uDFFE"}`),
	} {
		jws := chain.signBytes(t, hdrBytes, badPayload)
		if _, err := v.VerifyTransactionAt(jws, testNow); !errors.Is(err, appstore.ErrInvalidPayload) {
			t.Fatalf("%s: got %v, want ErrInvalidPayload", name, err)
		}
	}

	badHeader := []byte(`{"alg":"ES256","x5c":["` + base64.StdEncoding.EncodeToString(chain.leaf) + `","` + base64.StdEncoding.EncodeToString(chain.inter) + `","` + base64.StdEncoding.EncodeToString(chain.root) + `"],"extra":{"k":1,"k":2}}`)
	badHdrJWS := chain.signBytes(t, badHeader, []byte(`{"transactionId":"1","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production"}`))
	if _, err := v.VerifyTransactionAt(badHdrJWS, testNow); !errors.Is(err, appstore.ErrInvalidHeader) {
		t.Fatalf("nested duplicate key in header: got %v, want ErrInvalidHeader", err)
	}

	// 3. Superseded (isUpgraded == true) transactions never resolve to the old paid tier.
	tiers := appstore.NewProductTierMap()
	tiers.Insert(testProduct, "pro")
	withFallback := tiers.WithDefaultTier("free")
	futureExp := testNowMs + 60_000
	upgraded := true
	notUpgraded := false

	txUpgraded := appstore.StoreKitTransaction{
		ProductID:   testProduct,
		ExpiresDate: &futureExp,
		IsUpgraded:  &upgraded,
	}
	if got := txUpgraded.EntitlementStatus(testNowMs); got != appstore.EntitlementSuperseded || got.String() != "superseded" {
		t.Fatalf("upgraded status = %v (%q), want EntitlementSuperseded", got, got.String())
	}
	if _, ok := tiers.ResolveTransaction(txUpgraded, testNowMs); ok {
		t.Fatal("upgraded tx without fallback must not resolve to old paid tier")
	}
	if tier, ok := withFallback.ResolveTransaction(txUpgraded, testNowMs); !ok || tier != "free" {
		t.Fatalf("upgraded tx with fallback = (%q, %v), want (free, true)", tier, ok)
	}
	// Revocation still takes precedence over isUpgraded.
	rev := testNowMs + 1
	txUpgraded.RevocationDate = &rev
	if got := txUpgraded.EntitlementStatus(testNowMs); got != appstore.EntitlementRevoked {
		t.Fatalf("revoked+upgraded status = %v, want EntitlementRevoked", got)
	}
	// isUpgraded == false stays Active.
	txActive := appstore.StoreKitTransaction{
		ProductID:   testProduct,
		ExpiresDate: &futureExp,
		IsUpgraded:  &notUpgraded,
	}
	if got := txActive.EntitlementStatus(testNowMs); got != appstore.EntitlementActive {
		t.Fatalf("isUpgraded=false status = %v, want EntitlementActive", got)
	}
	if tier, ok := tiers.ResolveTransaction(txActive, testNowMs); !ok || tier != "pro" {
		t.Fatalf("isUpgraded=false tier = (%q, %v), want (pro, true)", tier, ok)
	}

	// 4. Custom root carrying a narrower non-CodeSigning EKU (EmailProtection) is rejected.
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen inter key: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	nb := time.Unix(int64(testNotBefore), 0).UTC()
	na := time.Unix(int64(testNotAfter), 0).UTC()
	rootTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Test Email-Only Root"},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create email root: %v", err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)
	interTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "Test Inter"},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions:       []pkix.Extension{{Id: oidIntermediateMarker, Value: []byte{0x05, 0x00}}},
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create inter: %v", err)
	}
	interCert, _ := x509.ParseCertificate(interDER)
	leafTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(12),
		Subject:               pkix.Name{CommonName: "Test Leaf"},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtraExtensions:       []pkix.Extension{{Id: oidLeafMarker, Value: []byte{0x05, 0x00}}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	emailChain := syntheticChain{root: rootDER, inter: interDER, leaf: leafDER, leafKey: leafKey}
	emailVerifier, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{rootDER}),
	)
	if err != nil {
		t.Fatalf("NewVerifier email root: %v", err)
	}
	jwsEmailRoot := emailChain.signJSON(t, sampleTransaction())
	if _, err := emailVerifier.VerifyTransactionAt(jwsEmailRoot, testNow); !errors.Is(err, appstore.ErrInvalidCertificateChain) {
		t.Fatalf("custom root with EmailProtection EKU: got %v, want ErrInvalidCertificateChain", err)
	}
}
