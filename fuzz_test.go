package appstore_test

import (
	"testing"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
)

// FuzzVerifyJWSAndX5C feeds arbitrary compact JWS strings into transaction,
// renewal, and app-transaction verification against a synthetic pinned chain.
func FuzzVerifyJWSAndX5C(f *testing.F) {
	chain := newSyntheticChain(f, defaultChainConfig())
	verifier := chain.verifier(f)

	f.Add(chain.signJSON(f, sampleTransaction()))
	f.Add(chain.signJSON(f, sampleRenewal()))
	f.Add("a.b.c")
	f.Add("")
	f.Add("eyJhbGciOiJub25lIn0.e30.AAAA")
	f.Add(tamperSignature(f, chain.signJSON(f, sampleTransaction())))

	f.Fuzz(func(_ *testing.T, jws string) {
		_, _ = verifier.VerifyTransactionAt(jws, testNow)
		_, _ = verifier.VerifyRenewalInfoAt(jws, testNow)
		_, _ = verifier.VerifyAppTransactionAt(jws, testNow)
	})
}

// FuzzVerifyNotification feeds arbitrary JWS strings into VerifyNotificationAt,
// exercising outer verification, container exclusivity, and nested JWS checks.
func FuzzVerifyNotification(f *testing.F) {
	chain := newSyntheticChain(f, defaultChainConfig())
	verifier := chain.verifier(f)

	tx := chain.signJSON(f, sampleTransaction())
	ren := chain.signJSON(f, sampleRenewal())
	f.Add(chain.signJSON(f, sampleNotification(&tx, &ren)))
	f.Add(chain.signJSON(f, sampleNotification(nil, nil)))
	f.Add(tamperSignature(f, chain.signJSON(f, sampleNotification(&tx, nil))))
	f.Add("not-a-jws")

	f.Fuzz(func(_ *testing.T, jws string) {
		_, _ = verifier.VerifyNotificationAt(jws, testNow)
	})
}

// FuzzProductTierMap exercises envelope parsing and ProductTierMap resolution
// across arbitrary timestamps and product IDs.
func FuzzProductTierMap(f *testing.F) {
	f.Add([]byte(`{"signedPayload":"a.b.c"}`), "com.example.sub", "plus", int64(1000), int64(2000), int64(0))
	f.Add([]byte(`{"signedPayload":"x","signedPayload":"y"}`), "", "free", int64(2000), int64(1000), int64(1500))
	f.Add([]byte(`not-json`), "prod-1", "tier-1", int64(-1), int64(0), int64(-1))
	f.Add([]byte(`{}`), "prod-2", "", int64(0), int64(0), int64(0))

	f.Fuzz(func(t *testing.T, envelope []byte, productID, tier string, nowMs, expiresMs, revokedMs int64) {
		_, _ = appstore.ParseNotificationEnvelope(envelope)

		tiers := appstore.NewProductTierMap().WithDefaultTier("fallback")
		tiers.Insert(productID, tier)
		tx := appstore.StoreKitTransaction{
			ProductID: productID,
			ExpiresDate: func() *int64 {
				if expiresMs == 0 {
					return nil
				}
				v := expiresMs
				return &v
			}(),
			RevocationDate: func() *int64 {
				if revokedMs == 0 {
					return nil
				}
				v := revokedMs
				return &v
			}(),
		}
		status := tx.EntitlementStatus(nowMs)
		gotTier, ok := tiers.ResolveTransaction(tx, nowMs)
		if !ok {
			t.Fatal("expected fallback tier when WithDefaultTier is configured")
		}
		if status != appstore.EntitlementActive && gotTier != "fallback" {
			t.Fatalf("inactive status %v returned %q instead of fallback", status, gotTier)
		}
	})
}
