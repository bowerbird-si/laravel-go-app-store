package appstore

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
)

// ErrInvalidEnvelope reports a malformed App Store Server Notifications V2 JSON
// body (not a JSON object, invalid UTF-8 or unpaired UTF-16 surrogates,
// duplicate keys anywhere in the document, case-folded `signedPayload`
// aliases, or missing/empty/non-string `signedPayload`).
var ErrInvalidEnvelope = errors.New("appstore: invalid notification envelope")

// ParseNotificationEnvelope extracts the non-empty `"signedPayload"` compact
// JWS string from an App Store Server Notifications V2 JSON request body.
//
// It requires a valid RFC 7493 JSON object (strict UTF-8, no unpaired UTF-16
// surrogates, no duplicate keys anywhere in the object tree, and no trailing
// tokens), exact case-sensitive `"signedPayload"` with a non-empty string
// value, and rejects any case-folded alias of `"signedPayload"` (even when the
// canonical `"signedPayload"` field is also present) so downstream case-folding
// decoders cannot disagree with the verified payload.
func ParseNotificationEnvelope(body []byte) (string, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return "", ErrInvalidEnvelope
	}

	var signedPayload string
	seen := false
	for dec.PeekKind() != '}' {
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() != '"' {
			return "", ErrInvalidEnvelope
		}
		key := keyTok.String()
		if containsUnicodeNoncharacter(key) {
			return "", ErrInvalidEnvelope
		}
		rawVal, err := dec.ReadValue()
		if err != nil {
			return "", ErrInvalidEnvelope
		}
		if err := checkRFC7493Value(rawVal); err != nil {
			return "", ErrInvalidEnvelope
		}
		if key == "signedPayload" {
			if seen || rawVal.Kind() != '"' {
				return "", ErrInvalidEnvelope
			}
			seen = true
			if err := jsonv2.Unmarshal(rawVal, &signedPayload); err != nil {
				return "", ErrInvalidEnvelope
			}
		} else if strings.EqualFold(key, "signedPayload") {
			// Reject case-folded aliases (including alongside canonical signedPayload).
			return "", ErrInvalidEnvelope
		}
	}

	endTok, err := dec.ReadToken()
	if err != nil || endTok.Kind() != '}' {
		return "", ErrInvalidEnvelope
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return "", ErrInvalidEnvelope
	}
	if !seen || signedPayload == "" {
		return "", ErrInvalidEnvelope
	}
	return signedPayload, nil
}
