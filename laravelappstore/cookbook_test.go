package laravelappstore_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
	"github.com/bowerbird-si/laravel-go-app-store/laravelappstore"
)

func TestCookbookRecipes(t *testing.T) {
	t.Parallel()

	chain := newSyntheticChain(t)
	verifier, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		testBundle,
		appstore.WithAppAppleID(testAppleID),
		appstore.WithRootCertificatesDER([][]byte{chain.root}),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// Recipe 1: verify a transaction and resolve a product tier.
	txJWS := chain.signJSON(t, map[string]any{
		"transactionId":         "tx-cookbook-1",
		"originalTransactionId": "tx-cookbook-1",
		"productId":             "com.example.subscription.monthly",
		"bundleId":              testBundle,
		"environment":           "Production",
		"appAppleId":            testAppleID,
		"expiresDate":           (testNow + 3600) * 1000,
	})
	tx, err := verifier.VerifyTransactionAt(txJWS, uint64(testNow))
	if err != nil {
		t.Fatalf("VerifyTransactionAt: %v", err)
	}
	tiers := appstore.NewProductTierMap().WithDefaultTier("free")
	tiers.Insert("com.example.subscription.monthly", "pro")
	tier, ok := tiers.ResolveTransaction(tx, testNow*1000)
	if !ok || tier != "pro" {
		t.Fatalf("ResolveTransaction = (%q, %v), want (pro, true)", tier, ok)
	}

	// Recipe 2: explicit route verifier in Laravel for Go.
	app, err := laravel.New(laravel.Options{
		Config: testConfig(config.Testing),
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post("/webhooks/app-store/reader", func(r *web.Request) *web.Response {
					note, ok := laravelappstore.VerifiedNotificationFrom(r)
					if !ok {
						return web.Abort(http.StatusUnauthorized)
					}
					return web.Text(note.Payload.NotificationUUID)
				}).Middleware(laravelappstore.NewVerifyNotification(verifier).WithMaxBodyBytes(128 * 1024).WithClock(fixedClock))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	body := chain.signedNotificationEnvelope(t, false)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhooks/app-store/reader", bytes.NewReader(body)))
	if rec.Code != http.StatusOK || rec.Body.String() != "uuid-webhook-1" {
		t.Fatalf("Laravel recipe: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Recipe 3: standard net/http wrapper.
	mux := http.NewServeMux()
	mw := laravelappstore.NewVerifyNotification(verifier).WithClock(fixedClock)
	mux.Handle("POST /webhooks/app-store", mw.WrapHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		note, ok := laravelappstore.VerifiedNotificationFrom(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(note.Payload.NotificationUUID))
	})))
	recHTTP := httptest.NewRecorder()
	mux.ServeHTTP(recHTTP, httptest.NewRequest(http.MethodPost, "/webhooks/app-store", bytes.NewReader(body)))
	if recHTTP.Code != http.StatusOK || recHTTP.Body.String() != "uuid-webhook-1" {
		t.Fatalf("net/http recipe: status=%d body=%q", recHTTP.Code, recHTTP.Body.String())
	}
}
