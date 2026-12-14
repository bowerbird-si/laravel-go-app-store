package laravelappstore_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
	"github.com/bowerbird-si/laravel-go-app-store/laravelappstore"
)

func FuzzEnvelopeAndMiddleware(f *testing.F) {
	chain := newSyntheticChain(f)
	v, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
	)
	if err != nil {
		f.Fatalf("NewVerifier: %v", err)
	}
	mw := laravelappstore.NewVerifyNotification(v).WithMaxBodyBytes(4096).WithClock(fixedClock)
	handler := mw.WrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	f.Add([]byte(`{}`))
	f.Add([]byte(`{"signedPayload":"a.b.c"}`))
	f.Add([]byte(`{"signedPayload":"","extra":1}`))
	f.Add([]byte(`{"signedPayload":"x","signedPayload":"y"}`))
	f.Add(chain.signedNotificationEnvelope(f, false))

	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = appstore.ParseNotificationEnvelope(body)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(body))
		handler.ServeHTTP(rec, req)
		switch rec.Code {
		case http.StatusOK, http.StatusBadRequest, http.StatusUnauthorized, http.StatusRequestEntityTooLarge:
		default:
			t.Fatalf("unexpected status %d for body len=%d", rec.Code, len(body))
		}
	})
}
