package appstore_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-app-store"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(appstore.Version != "")
	// Output: true
}
