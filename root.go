package appstore

import (
	"bytes"
	_ "embed"
)

//go:embed certs/AppleRootCA-G3.cer
var appleRootCAG3DER []byte

// AppleRootCAG3SHA256 is the lowercase hexadecimal SHA-256 fingerprint of the
// bundled Apple Root CA - G3 DER certificate.
const AppleRootCAG3SHA256 = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"

// AppleRootCAG3DER returns a fresh copy of the DER-encoded Apple Root CA - G3
// certificate (583 bytes). Returning a copy prevents callers from mutating the
// bundled trust anchor.
func AppleRootCAG3DER() []byte {
	return bytes.Clone(appleRootCAG3DER)
}
