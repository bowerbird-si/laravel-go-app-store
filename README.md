# laravel-go-app-store

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-app-store/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-app-store/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-app-store) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-app-store/) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Apple StoreKit 2 JWS and App Store Server Notifications V2 cryptographic verifier with `x5c` Apple Root CA - G3 chain validation for Go and Laravel for Go (`laravelappstore`).

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-app-store
```

```go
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
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-app-store/blob/main/docs/index.md):

- [Getting started](https://github.com/bowerbird-si/laravel-go-app-store/blob/main/docs/getting-started.md) — install, configure `APP_STORE_*`, and register `laravelappstore.New()`
- [Cookbook](https://github.com/bowerbird-si/laravel-go-app-store/blob/main/docs/cookbook.md) — verify transactions, mount webhook middleware, map tiers, and test with synthetic chains
- [Differences from the Rust package](https://github.com/bowerbird-si/laravel-go-app-store/blob/main/docs/differences-from-rust.md) — comparison with `laravel-rust-app-store`
- [Security](https://github.com/bowerbird-si/laravel-go-app-store/blob/main/docs/security.md) — trust anchor, `x5c` validation, body caps, and offline revocation limits
- [Troubleshooting](https://github.com/bowerbird-si/laravel-go-app-store/blob/main/docs/troubleshooting.md) — error reference and HTTP status codes

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-app-store` | `go.laravel.com` v0.4.0 | v0.4.0 | v0.4.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
29 tests · 5 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-app-store`](https://github.com/bowerbird-si/laravel-rust-app-store): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Built for Laravel for Go. Bundles Apple's public Root CA - G3 certificate; see [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
