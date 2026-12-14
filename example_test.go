package appstore_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	verifier, err := appstore.NewVerifier(
		appstore.EnvironmentProduction,
		"com.example.app",
		appstore.WithAppAppleID(123456789),
	)
	if err != nil {
		panic(err)
	}

	tiers := appstore.NewProductTierMap().WithDefaultTier("free")
	tiers.Insert("com.example.subscription.monthly", "subscriber")

	sum := sha256.Sum256(appstore.AppleRootCAG3DER())
	tier, _ := tiers.Resolve("com.example.subscription.monthly")
	_, badErr := verifier.VerifyTransaction("malformed")
	fmt.Println(hex.EncodeToString(sum[:]) == appstore.AppleRootCAG3SHA256, tier, badErr != nil)
	// Output: true subscriber true
}
