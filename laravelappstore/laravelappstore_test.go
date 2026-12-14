package laravelappstore_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
	"github.com/bowerbird-si/laravel-go-app-store/laravelappstore"
)

const (
	testNow     int64  = 1_800_000_000
	testBundle  string = "com.example.app"
	testAppleID int64  = 123456789
)

var (
	oidLeafMarker         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	oidIntermediateMarker = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
)

type syntheticChain struct {
	root    []byte
	inter   []byte
	leaf    []byte
	leafKey *ecdsa.PrivateKey
}

func newSyntheticChain(t testing.TB) syntheticChain {
	t.Helper()

	nb := time.Unix(1_577_836_800, 0).UTC()
	na := time.Unix(2_208_988_800, 0).UTC()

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

	rootTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}

	interTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{{
			Id:    oidIntermediateMarker,
			Value: []byte{0x05, 0x00},
		}},
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create inter: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse inter: %v", err)
	}

	leafTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Test Leaf"},
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{
			Id:    oidLeafMarker,
			Value: []byte{0x05, 0x00},
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}

	return syntheticChain{
		root:    rootDER,
		inter:   interDER,
		leaf:    leafDER,
		leafKey: leafKey,
	}
}

func (c syntheticChain) signJSON(t testing.TB, payload any) string {
	t.Helper()
	hdrBytes, err := json.Marshal(map[string]any{
		"alg": "ES256",
		"x5c": []string{
			base64.StdEncoding.EncodeToString(c.leaf),
			base64.StdEncoding.EncodeToString(c.inter),
			base64.StdEncoding.EncodeToString(c.root),
		},
	})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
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

func (c syntheticChain) signedNotificationEnvelope(t testing.TB, tamperNested bool) []byte {
	t.Helper()
	txJWS := c.signJSON(t, map[string]any{
		"transactionId":         "tx-100",
		"originalTransactionId": "tx-100",
		"productId":             "com.example.pro.monthly",
		"bundleId":              testBundle,
		"environment":           "Production",
		"appAppleId":            testAppleID,
	})
	if tamperNested {
		txJWS = tamperSignature(t, txJWS)
	}
	outerJWS := c.signJSON(t, map[string]any{
		"notificationType": "DID_RENEW",
		"notificationUUID": "uuid-webhook-1",
		"data": map[string]any{
			"bundleId":              testBundle,
			"environment":           "Production",
			"appAppleId":            testAppleID,
			"signedTransactionInfo": txJWS,
		},
	})
	raw, err := json.Marshal(map[string]string{"signedPayload": outerJWS})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
}

func tamperSignature(t testing.TB, jws string) string {
	t.Helper()
	idx := strings.LastIndexByte(jws, '.')
	sig, err := base64.RawURLEncoding.DecodeString(jws[idx+1:])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	sig[0] ^= 0x01
	return jws[:idx+1] + base64.RawURLEncoding.EncodeToString(sig)
}

func testConfig(env config.Environment) *config.Config {
	cfg := config.Default()
	cfg.App.Env = env
	cfg.App.Key = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	return cfg
}

func fixedClock() time.Time {
	return time.Unix(testNow, 0).UTC()
}

type failingReader struct {
	err error
}

func (f failingReader) Read([]byte) (int, error) {
	return 0, f.err
}

func (f failingReader) Close() error {
	return nil
}

type zeroReader struct{}

func (zeroReader) Read([]byte) (int, error) {
	return 0, nil
}

func (zeroReader) Close() error {
	return nil
}

type chunkedBody struct {
	chunks [][]byte
	idx    int
}

func (b *chunkedBody) Read(p []byte) (int, error) {
	if b.idx >= len(b.chunks) {
		return 0, io.EOF
	}
	n := copy(p, b.chunks[b.idx])
	b.chunks[b.idx] = b.chunks[b.idx][n:]
	if len(b.chunks[b.idx]) == 0 {
		b.idx++
	}
	return n, nil
}

func (b *chunkedBody) Close() error {
	return nil
}

type trailerBody struct {
	data    []byte
	trailer http.Header
}

func (b *trailerBody) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		b.trailer.Set("X-Checksum", "abc")
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func (b *trailerBody) Close() error {
	return nil
}

func TestVerifyNotificationMiddlewareEndToEndAndStreamedCaps(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t)
	body := chain.signedNotificationEnvelope(t, false)

	var handlerCalls atomic.Int64
	app, err := laravel.New(laravel.Options{
		Config: testConfig(config.Testing),
		Packages: []laravel.Package{
			laravelappstore.New(func(cfg *laravelappstore.Config) {
				cfg.Environment = appstore.EnvironmentProduction
				cfg.BundleID = testBundle
				id := testAppleID
				cfg.AppAppleID = &id
				cfg.RootCertificatesDER = [][]byte{chain.root}
				cfg.MaxBodyBytes = int64(len(body))
			}),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post("/webhooks/app-store", func(r *web.Request) *web.Response {
					handlerCalls.Add(1)
					note, ok := laravelappstore.VerifiedNotificationFrom(r)
					if !ok || note == nil {
						t.Errorf("VerifiedNotificationFrom returned (%v, %v)", note, ok)
						return web.Text("missing").WithStatus(http.StatusInternalServerError)
					}
					if note.Payload.NotificationUUID != "uuid-webhook-1" || note.Transaction == nil || note.Transaction.TransactionID != "tx-100" {
						t.Errorf("unexpected notification: %+v", note)
					}
					restored, err := io.ReadAll(r.Body)
					if err != nil || !bytes.Equal(restored, body) {
						t.Errorf("restored body mismatch: err=%v len=%d want=%d", err, len(restored), len(body))
					}
					if r.ContentLength != int64(len(body)) {
						t.Errorf("ContentLength = %d, want %d", r.ContentLength, len(body))
					}
					rc, err := r.GetBody()
					if err != nil {
						t.Errorf("GetBody error: %v", err)
					} else {
						again, _ := io.ReadAll(rc)
						_ = rc.Close()
						if !bytes.Equal(again, body) {
							t.Errorf("GetBody mismatch")
						}
					}
					return web.Text(note.Payload.NotificationUUID)
				}).Middleware(laravelappstore.VerifyFromApp().WithClock(fixedClock))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	// Streamed body at exact cap succeeds.
	mid := len(body) / 2
	req := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", &chunkedBody{
		chunks: [][]byte{bytes.Clone(body[:mid]), bytes.Clone(body[mid:])},
	})
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "uuid-webhook-1" {
		t.Fatalf("exact cap streamed: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("handlerCalls = %d, want 1", handlerCalls.Load())
	}

	// Streamed body 1 byte over cap -> 413 without running handler.
	over := append(bytes.Clone(body), ' ')
	reqOver := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", &chunkedBody{
		chunks: [][]byte{bytes.Clone(over[:mid]), bytes.Clone(over[mid:])},
	})
	reqOver.ContentLength = -1
	recOver := httptest.NewRecorder()
	app.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusRequestEntityTooLarge || recOver.Body.String() != "request body too large" {
		t.Fatalf("over cap streamed: status=%d body=%q", recOver.Code, recOver.Body.String())
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("handler ran on over-cap request")
	}
}

func TestVerifyNotificationMiddlewareRejectionsAndStatusCodes(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t)
	v, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	var calls atomic.Int64
	app, err := laravel.New(laravel.Options{
		Config: testConfig(config.Testing),
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				mw := laravelappstore.NewVerifyNotification(v).WithClock(fixedClock)
				route.Post("/webhooks/app-store", func(r *web.Request) *web.Response {
					calls.Add(1)
					return web.NoContent()
				}).Middleware(mw)
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	send := func(req *http.Request) (int, string) {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Tampered outer JWS -> 401 generic message.
	validBody := chain.signedNotificationEnvelope(t, false)
	var envMap map[string]string
	_ = json.Unmarshal(validBody, &envMap)
	tamperedOuter, _ := json.Marshal(map[string]string{"signedPayload": tamperSignature(t, envMap["signedPayload"])})
	if code, msg := send(httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(tamperedOuter))); code != http.StatusUnauthorized || msg != "invalid App Store notification signature" {
		t.Fatalf("tampered outer: status=%d body=%q", code, msg)
	}

	// Tampered nested JWS -> 401 generic message.
	tamperedNested := chain.signedNotificationEnvelope(t, true)
	if code, msg := send(httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(tamperedNested))); code != http.StatusUnauthorized || msg != "invalid App Store notification signature" {
		t.Fatalf("tampered nested: status=%d body=%q", code, msg)
	}

	// Malformed envelopes -> 400.
	for _, bad := range []string{
		``,
		`not json`,
		`{}`,
		`{"signedPayload":""}`,
		`{"signedPayload":null}`,
		`{"signedPayload":"a","signedPayload":"b"}`,
		`{"SIGNEDPAYLOAD":"a.b.c"}`,
	} {
		if code, msg := send(httptest.NewRequest(http.MethodPost, "/webhooks/app-store", strings.NewReader(bad))); code != http.StatusBadRequest || msg != "invalid App Store notification envelope" {
			t.Fatalf("envelope %q: status=%d body=%q", bad, code, msg)
		}
	}

	// Body read error -> 400.
	errReq := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", failingReader{err: errors.New("boom")})
	if code, _ := send(errReq); code != http.StatusBadRequest {
		t.Fatalf("body read error: status=%d, want 400", code)
	}

	// Consecutive empty reads -> 400.
	zeroReq := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", zeroReader{})
	if code, _ := send(zeroReq); code != http.StatusBadRequest {
		t.Fatalf("empty reads: status=%d, want 400", code)
	}

	// MaxBytesError -> 413.
	maxReq := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", failingReader{err: &http.MaxBytesError{Limit: 10}})
	if code, _ := send(maxReq); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("MaxBytesError: status=%d, want 413", code)
	}

	// Announced Trailer header -> 400.
	announcedTrailer := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(validBody))
	announcedTrailer.Header.Set("Trailer", "X-Checksum")
	if code, _ := send(announcedTrailer); code != http.StatusBadRequest {
		t.Fatalf("announced trailer: status=%d, want 400", code)
	}

	// Populated r.Trailer (shared map mutated at EOF as net/http does) -> 400.
	popReq := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", nil)
	popReq.Trailer = http.Header{}
	popReq.Body = &trailerBody{data: bytes.Clone(validBody), trailer: popReq.Trailer}
	if code, _ := send(popReq); code != http.StatusBadRequest {
		t.Fatalf("populated trailer: status=%d, want 400", code)
	}

	if calls.Load() != 0 {
		t.Fatalf("handler ran %d times on rejected requests", calls.Load())
	}
}

func TestVerifyNotificationJWSLimitAndFailClosedPaths(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t)
	validBody := chain.signedNotificationEnvelope(t, false)

	// Verifier with tighter JWS cap than HTTP body cap returns 413 on ErrJWSTooLarge.
	tightVerifier, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
		appstore.WithMaxJWSBytes(128),
	)
	if err != nil {
		t.Fatalf("NewVerifier tight: %v", err)
	}

	mwTight := laravelappstore.NewVerifyNotification(tightVerifier).WithMaxBodyBytes(64 * 1024).WithClock(fixedClock)
	rec := httptest.NewRecorder()
	mwTight.WrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not run")
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(validBody)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("tight JWS cap: status=%d, want 413", rec.Code)
	}

	// Pre-epoch clock -> 500.
	v, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	preEpoch := laravelappstore.NewVerifyNotification(v).WithClock(func() time.Time { return time.Unix(-1, 0).UTC() })
	recPre := httptest.NewRecorder()
	preEpoch.WrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler must not run")
	})).ServeHTTP(recPre, httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(validBody)))
	if recPre.Code != http.StatusInternalServerError {
		t.Fatalf("pre-epoch clock: status=%d, want 500", recPre.Code)
	}

	// Nil middleware, nil verifier, and non-positive MaxBodyBytes all fail closed with 500.
	var nilMW *laravelappstore.VerifyNotification
	for name, mw := range map[string]*laravelappstore.VerifyNotification{
		"nil":             nilMW,
		"nil-verifier":    laravelappstore.NewVerifyNotification(nil),
		"zero-cap":        laravelappstore.NewVerifyNotification(v).WithMaxBodyBytes(0),
		"negative-cap":    laravelappstore.NewVerifyNotification(v).WithMaxBodyBytes(-5),
		"app-without-ctx": laravelappstore.VerifyFromApp(),
	} {
		recFail := httptest.NewRecorder()
		mw.WrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("%s: handler ran", name)
		})).ServeHTTP(recFail, httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(validBody)))
		if recFail.Code != http.StatusInternalServerError {
			t.Fatalf("%s: status=%d, want 500", name, recFail.Code)
		}
	}

	// WrapHTTP happy path restores body and attaches VerifiedNotification.
	okMW := laravelappstore.NewVerifyNotification(v).WithClock(fixedClock)
	recOK := httptest.NewRecorder()
	okMW.WrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note, ok := laravelappstore.VerifiedNotificationFrom(r.Context())
		if !ok || note.Payload.NotificationUUID != "uuid-webhook-1" {
			t.Errorf("WrapHTTP missing notification: %v %v", note, ok)
		}
		raw, _ := io.ReadAll(r.Body)
		if !bytes.Equal(raw, validBody) {
			t.Errorf("WrapHTTP restored body mismatch")
		}
		w.WriteHeader(http.StatusAccepted)
	})).ServeHTTP(recOK, httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(validBody)))
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("WrapHTTP happy path: status=%d, want 202", recOK.Code)
	}
}

func TestPackageBootValidationEnvAndRedaction(t *testing.T) {
	t.Parallel()

	// Production boot without credentials fails fast.
	if _, err := laravel.New(laravel.Options{
		Config:   testConfig(config.Production),
		Packages: []laravel.Package{laravelappstore.New()},
	}); !errors.Is(err, laravelappstore.ErrNotConfigured) {
		t.Fatalf("production unconfigured: got %v, want ErrNotConfigured", err)
	}

	// Testing boot without credentials succeeds with deferred ErrNotConfigured.
	appUnconf, err := laravel.New(laravel.Options{
		Config:   testConfig(config.Testing),
		Packages: []laravel.Package{laravelappstore.New()},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post("/webhooks/app-store", func(r *web.Request) *web.Response {
					return web.NoContent()
				}).Middleware(laravelappstore.VerifyFromApp())
			},
		},
	})
	if err != nil {
		t.Fatalf("testing unconfigured boot: %v", err)
	}
	t.Cleanup(func() { _ = appUnconf.Close() })

	svc := laravelappstore.From(appUnconf.Context(context.Background()))
	if !errors.Is(svc.ConfigError(), laravelappstore.ErrNotConfigured) {
		t.Fatalf("ConfigError = %v, want ErrNotConfigured", svc.ConfigError())
	}
	if _, err := svc.Verifier(); !errors.Is(err, laravelappstore.ErrNotConfigured) {
		t.Fatalf("Verifier = %v, want ErrNotConfigured", err)
	}
	rec := httptest.NewRecorder()
	appUnconf.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/app-store", strings.NewReader(`{"signedPayload":"a.b.c"}`)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unconfigured middleware status = %d, want 500", rec.Code)
	}

	// Invalid config fails even outside production.
	if _, err := laravel.New(laravel.Options{
		Config: testConfig(config.Testing),
		Packages: []laravel.Package{
			laravelappstore.New(func(cfg *laravelappstore.Config) {
				cfg.Environment = appstore.Environment("Xcode")
			}),
		},
	}); !errors.Is(err, appstore.ErrUnsupportedEnvironment) {
		t.Fatalf("invalid env in testing: got %v, want ErrUnsupportedEnvironment", err)
	}

	if _, err := laravel.New(laravel.Options{
		Config: testConfig(config.Testing),
		Packages: []laravel.Package{
			laravelappstore.New(func(cfg *laravelappstore.Config) {
				cfg.MaxBodyBytes = 0
			}),
		},
	}); err == nil {
		t.Fatal("expected error for zero MaxBodyBytes")
	}

	// Nil package fails cleanly.
	var nilPkg *laravelappstore.Package
	if _, err := laravel.New(laravel.Options{
		Config:   testConfig(config.Testing),
		Packages: []laravel.Package{nilPkg},
	}); err == nil {
		t.Fatal("expected error for nil Package")
	}

	// TryFrom outside application context returns (nil, false).
	if s, ok := laravelappstore.TryFrom(context.Background()); ok || s != nil {
		t.Fatalf("TryFrom(background) = (%v, %v), want (nil, false)", s, ok)
	}
	if n, ok := laravelappstore.VerifiedNotificationFrom(context.Background()); ok || n != nil {
		t.Fatalf("VerifiedNotificationFrom(background) = (%v, %v), want (nil, false)", n, ok)
	}

	// Formatting / JSON / Text redaction for value and pointer forms.
	cfgVal := laravelappstore.Config{
		Environment:         appstore.EnvironmentSandbox,
		BundleID:            testBundle,
		MaxJWSBytes:         appstore.DefaultMaxJWSBytes,
		MaxBodyBytes:        laravelappstore.DefaultMaxBodyBytes,
		RootCertificatesDER: [][]byte{[]byte("SECRET-ROOT-MARKER")},
	}
	for _, s := range []string{
		cfgVal.String(),
		fmt.Sprintf("%#v", cfgVal),
		fmt.Sprintf("%+v", &cfgVal),
		cfgVal.LogValue().String(),
		svc.String(),
		(*svc).String(),
		fmt.Sprintf("%#v", *svc),
		svc.LogValue().String(),
	} {
		if strings.Contains(s, "SECRET-ROOT-MARKER") {
			t.Fatalf("redaction leaked root bytes: %q", s)
		}
	}
	if b, err := json.Marshal(cfgVal); err != nil || strings.Contains(string(b), "SECRET-ROOT-MARKER") {
		t.Fatalf("Config JSON leaked: %q %v", string(b), err)
	}
	if b, err := json.Marshal(*svc); err != nil || !strings.Contains(string(b), "laravelappstore.Service{") {
		t.Fatalf("Service JSON unexpected: %q %v", string(b), err)
	}
	mw := svc.VerifyNotificationMiddleware()
	if b, err := json.Marshal(*mw); err != nil || !strings.Contains(string(b), "laravelappstore.VerifyNotification{") {
		t.Fatalf("VerifyNotification JSON unexpected: %q %v", string(b), err)
	}
}

func TestPackageReadsEnvironmentVariables(t *testing.T) {
	t.Parallel()

	// Valid production env boots cleanly with default Apple Root CA - G3.
	app, err := laravel.New(laravel.Options{
		Config: testConfig(config.Production),
		Env: config.NewEnv(map[string]string{
			"APP_STORE_ENVIRONMENT":    "Production",
			"APP_STORE_BUNDLE_ID":      "com.example.app",
			"APP_STORE_APPLE_ID":       "123456789",
			"APP_STORE_MAX_JWS_BYTES":  "32768",
			"APP_STORE_MAX_BODY_BYTES": "131072",
		}),
		Packages: []laravel.Package{laravelappstore.New()},
	})
	if err != nil {
		t.Fatalf("valid env boot: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	svc := laravelappstore.From(app.Context(context.Background()))
	if svc.ConfigError() != nil {
		t.Fatalf("ConfigError = %v", svc.ConfigError())
	}
	if _, err := svc.Verifier(); err != nil {
		t.Fatalf("Verifier: %v", err)
	}
	if svc.MaxBodyBytes() != 131072 {
		t.Fatalf("MaxBodyBytes = %d, want 131072", svc.MaxBodyBytes())
	}

	// Invalid env values fail fast even outside production.
	for name, envMap := range map[string]map[string]string{
		"bad-env":      {"APP_STORE_ENVIRONMENT": "Xcode"},
		"bad-apple-id": {"APP_STORE_APPLE_ID": "0"},
		"bad-jws-cap":  {"APP_STORE_MAX_JWS_BYTES": "2000000"},
		"bad-body-cap": {"APP_STORE_MAX_BODY_BYTES": "-1"},
	} {
		if _, err := laravel.New(laravel.Options{
			Config:   testConfig(config.Testing),
			Env:      config.NewEnv(envMap),
			Packages: []laravel.Package{laravelappstore.New()},
		}); err == nil {
			t.Fatalf("%s: expected boot error", name)
		}
	}

	// Zero-value Service agrees on ConfigError() and Verifier().
	var zeroSvc laravelappstore.Service
	if !errors.Is(zeroSvc.ConfigError(), laravelappstore.ErrNotConfigured) {
		t.Fatalf("zero Service.ConfigError = %v, want ErrNotConfigured", zeroSvc.ConfigError())
	}
	if _, err := zeroSvc.Verifier(); !errors.Is(err, laravelappstore.ErrNotConfigured) {
		t.Fatalf("zero Service.Verifier = %v, want ErrNotConfigured", err)
	}
}

func TestRouteLimitsAndJSONContentTypeAndCaseFoldedAliases(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t)
	v, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	var calls atomic.Int64
	app, err := laravel.New(laravel.Options{
		Config: testConfig(config.Testing),
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				mw := laravelappstore.NewVerifyNotification(v).WithMaxBodyBytes(64 * 1024).WithClock(fixedClock)
				route.Post("/webhooks/tight", func(r *web.Request) *web.Response {
					calls.Add(1)
					return web.NoContent()
				}).Middleware(mw).Limits(web.Limits{Body: 64})
				route.Post("/webhooks/json", func(r *web.Request) *web.Response {
					calls.Add(1)
					note, ok := laravelappstore.VerifiedNotificationFrom(r)
					if !ok {
						return web.Abort(http.StatusUnauthorized)
					}
					return web.Text(note.Payload.NotificationUUID)
				}).Middleware(mw)
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	validBody := chain.signedNotificationEnvelope(t, false)

	// Route Limits.Body smaller than middleware MaxBodyBytes returns 413 with application/json.
	reqTight := httptest.NewRequest(http.MethodPost, "/webhooks/tight", bytes.NewReader(validBody))
	reqTight.Header.Set("Content-Type", "application/json")
	recTight := httptest.NewRecorder()
	app.ServeHTTP(recTight, reqTight)
	if recTight.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("tight route Limits.Body: status=%d, want 413", recTight.Code)
	}
	if calls.Load() != 0 {
		t.Fatal("handler ran despite route Limits.Body rejection")
	}

	// Case-folded alias alongside canonical signedPayload rejected with 400 in both field orders.
	var envMap map[string]string
	_ = json.Unmarshal(validBody, &envMap)
	validJWS := envMap["signedPayload"]
	for name, body := range map[string]string{
		"canonical-first": `{"signedPayload":"` + validJWS + `","SIGNEDPAYLOAD":"x.y.z"}`,
		"alias-first":     `{"SIGNEDPAYLOAD":"x.y.z","signedPayload":"` + validJWS + `"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/json", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d, want 400", name, rec.Code)
		}
	}

	// Valid request with Content-Type: application/json succeeds.
	reqOK := httptest.NewRequest(http.MethodPost, "/webhooks/json", bytes.NewReader(validBody))
	reqOK.Header.Set("Content-Type", "application/json")
	recOK := httptest.NewRecorder()
	app.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || recOK.Body.String() != "uuid-webhook-1" {
		t.Fatalf("valid JSON request: status=%d body=%q", recOK.Code, recOK.Body.String())
	}
}
