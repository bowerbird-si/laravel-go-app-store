package laravelappstore_test

import (
	"bytes"
	"crypto/subtle"
	"errors"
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

var errAccountMismatch = errors.New("transaction does not belong to the authenticated customer")

// resolveTierForCustomer mirrors Cookbook recipe 1: authenticate the JWS,
// bind it to the authenticated customer via AppAccountToken (or a prior
// server-side originalTransactionId association), then resolve the tier.
func resolveTierForCustomer(
	verifier *appstore.Verifier,
	tiers *appstore.ProductTierMap,
	signedJWS string,
	customerToken string,
	knownOwnedOriginalTxIDs map[string]bool,
	nowSecs uint64,
) (string, error) {
	tx, err := verifier.VerifyTransactionAt(signedJWS, nowSecs)
	if err != nil {
		return "", err
	}
	bound := false
	if tx.AppAccountToken != nil && customerToken != "" {
		bound = subtle.ConstantTimeCompare([]byte(*tx.AppAccountToken), []byte(customerToken)) == 1
	} else if knownOwnedOriginalTxIDs[tx.OriginalTransactionID] {
		bound = true
	}
	if !bound {
		return "", errAccountMismatch
	}
	tier, _ := tiers.ResolveTransaction(tx, int64(nowSecs)*1000)
	return tier, nil
}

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

	tiers := appstore.NewProductTierMap().WithDefaultTier("free")
	tiers.Insert("com.example.subscription.monthly", "pro")

	const customerToken = "11111111-2222-4333-8444-555555555555"

	// Recipe 1a: matching AppAccountToken grants the paid tier.
	txBoundJWS := chain.signJSON(t, map[string]any{
		"transactionId":         "tx-cookbook-1",
		"originalTransactionId": "tx-cookbook-1",
		"productId":             "com.example.subscription.monthly",
		"bundleId":              testBundle,
		"environment":           "Production",
		"appAppleId":            testAppleID,
		"appAccountToken":       customerToken,
		"expiresDate":           (testNow + 3600) * 1000,
	})
	tier, err := resolveTierForCustomer(verifier, tiers, txBoundJWS, customerToken, nil, uint64(testNow))
	if err != nil || tier != "pro" {
		t.Fatalf("bound customer: got (%q, %v), want (pro, nil)", tier, err)
	}

	// Recipe 1b: mismatched AppAccountToken is rejected even for a valid Apple transaction.
	if _, err := resolveTierForCustomer(verifier, tiers, txBoundJWS, "99999999-8888-4777-8666-555555555555", nil, uint64(testNow)); !errors.Is(err, errAccountMismatch) {
		t.Fatalf("mismatched customer token: got %v, want errAccountMismatch", err)
	}

	// Recipe 1c: missing AppAccountToken without an existing trusted binding is rejected.
	txUnboundJWS := chain.signJSON(t, map[string]any{
		"transactionId":         "tx-cookbook-2",
		"originalTransactionId": "tx-cookbook-2",
		"productId":             "com.example.subscription.monthly",
		"bundleId":              testBundle,
		"environment":           "Production",
		"appAppleId":            testAppleID,
		"expiresDate":           (testNow + 3600) * 1000,
	})
	if _, err := resolveTierForCustomer(verifier, tiers, txUnboundJWS, customerToken, nil, uint64(testNow)); !errors.Is(err, errAccountMismatch) {
		t.Fatalf("missing account binding: got %v, want errAccountMismatch", err)
	}

	// Recipe 1d: superseded (isUpgraded == true) transaction with future expiry resolves to fallback, not old paid tier.
	txSupersededJWS := chain.signJSON(t, map[string]any{
		"transactionId":         "tx-cookbook-3",
		"originalTransactionId": "tx-cookbook-3",
		"productId":             "com.example.subscription.monthly",
		"bundleId":              testBundle,
		"environment":           "Production",
		"appAppleId":            testAppleID,
		"appAccountToken":       customerToken,
		"expiresDate":           (testNow + 3600) * 1000,
		"isUpgraded":            true,
	})
	tierSup, err := resolveTierForCustomer(verifier, tiers, txSupersededJWS, customerToken, nil, uint64(testNow))
	if err != nil || tierSup != "free" {
		t.Fatalf("superseded tx: got (%q, %v), want (free, nil)", tierSup, err)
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
