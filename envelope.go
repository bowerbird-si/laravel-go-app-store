package appstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// ErrInvalidEnvelope reports a malformed App Store Server Notifications V2 JSON
// body (not a JSON object, duplicate keys, or missing/empty/non-string
// `signedPayload`).
var ErrInvalidEnvelope = errors.New("appstore: invalid notification envelope")

// ParseNotificationEnvelope extracts the non-empty `"signedPayload"` compact
// JWS string from an App Store Server Notifications V2 JSON request body.
//
// It requires a JSON object with no trailing data, exact case-sensitive
// `"signedPayload"`, no duplicate `"signedPayload"` fields, and a non-empty
// string value.
func ParseNotificationEnvelope(body []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return "", ErrInvalidEnvelope
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", ErrInvalidEnvelope
	}

	var signedPayload string
	seenKeys := make(map[string]struct{})
	seen := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", ErrInvalidEnvelope
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", ErrInvalidEnvelope
		}
		if _, dup := seenKeys[key]; dup {
			return "", ErrInvalidEnvelope
		}
		seenKeys[key] = struct{}{}
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return "", ErrInvalidEnvelope
		}
		if key == "signedPayload" {
			seen = true
			if bytes.Equal(bytes.TrimSpace(rawVal), []byte("null")) {
				return "", ErrInvalidEnvelope
			}
			if err := json.Unmarshal(rawVal, &signedPayload); err != nil {
				return "", ErrInvalidEnvelope
			}
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return "", ErrInvalidEnvelope
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return "", ErrInvalidEnvelope
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", ErrInvalidEnvelope
	}
	if !seen || signedPayload == "" {
		return "", ErrInvalidEnvelope
	}
	return signedPayload, nil
}
