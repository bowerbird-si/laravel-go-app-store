package laravelappstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"go.laravel.com/config"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
)

// DefaultMaxBodyBytes is the default inclusive maximum HTTP request body size
// accepted by [VerifyNotification] (64 KiB).
const DefaultMaxBodyBytes int64 = 64 * 1024

// Config holds the Laravel for Go App Store verifier settings. [New] reads
// `APP_STORE_*` environment variables first and then applies any configure
// callbacks passed in code.
//
// String, GoString, Format, LogValue, MarshalText, and MarshalJSON omit
// certificate DER bytes and internal error text.
type Config struct {
	// Environment selects Production or Sandbox (`APP_STORE_ENVIRONMENT`, default Production).
	Environment appstore.Environment
	// BundleID is the expected app bundle identifier (`APP_STORE_BUNDLE_ID`).
	BundleID string
	// AppAppleID is the expected numeric App Store application identifier
	// (`APP_STORE_APPLE_ID`). Required for Production; checked when set on Sandbox.
	AppAppleID *int64
	// MaxJWSBytes sets the inclusive per-JWS byte cap (`APP_STORE_MAX_JWS_BYTES`,
	// default 65536, max 1048576).
	MaxJWSBytes int
	// MaxBodyBytes sets the inclusive HTTP request body cap for
	// [VerifyNotification] (`APP_STORE_MAX_BODY_BYTES`, default 65536).
	MaxBodyBytes int64
	// RootCertificatesDER optionally replaces the default Apple Root CA - G3
	// trust anchor set (useful for synthetic test chains).
	RootCertificatesDER [][]byte
	// AdditionalRootsDER optionally appends extra DER-encoded trust anchors
	// alongside Apple Root CA - G3.
	AdditionalRootsDER [][]byte
	// Verifier optionally supplies a pre-built [*appstore.Verifier] directly,
	// bypassing environment-based verifier construction.
	Verifier *appstore.Verifier

	envErr error
}

func defaultConfig() Config {
	return Config{
		Environment:  appstore.EnvironmentProduction,
		MaxJWSBytes:  appstore.DefaultMaxJWSBytes,
		MaxBodyBytes: DefaultMaxBodyBytes,
	}
}

func (c *Config) readFrom(env *config.Env) {
	if env == nil {
		return
	}
	if raw, ok := env.Lookup("APP_STORE_ENVIRONMENT"); ok && strings.TrimSpace(raw) != "" {
		parsed, err := appstore.ParseEnvironment(strings.TrimSpace(raw))
		if err != nil {
			c.envErr = errors.Join(c.envErr, errors.New("APP_STORE_ENVIRONMENT must be Production or Sandbox"))
		} else {
			c.Environment = parsed
		}
	}
	if raw, ok := env.Lookup("APP_STORE_BUNDLE_ID"); ok {
		c.BundleID = strings.TrimSpace(raw)
	}
	if raw, ok := env.Lookup("APP_STORE_APPLE_ID"); ok && strings.TrimSpace(raw) != "" {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 {
			c.envErr = errors.Join(c.envErr, errors.New("APP_STORE_APPLE_ID must be a positive integer"))
		} else {
			c.AppAppleID = &id
		}
	}
	if raw, ok := env.Lookup("APP_STORE_MAX_JWS_BYTES"); ok && strings.TrimSpace(raw) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 1 || n > appstore.MaxAllowedJWSBytes {
			c.envErr = errors.Join(c.envErr, fmt.Errorf("APP_STORE_MAX_JWS_BYTES must be between 1 and %d", appstore.MaxAllowedJWSBytes))
		} else {
			c.MaxJWSBytes = n
		}
	}
	if raw, ok := env.Lookup("APP_STORE_MAX_BODY_BYTES"); ok && strings.TrimSpace(raw) != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || n <= 0 {
			c.envErr = errors.Join(c.envErr, errors.New("APP_STORE_MAX_BODY_BYTES must be a positive integer"))
		} else {
			c.MaxBodyBytes = n
		}
	}
}

func cloneDERList(in [][]byte) [][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = bytes.Clone(b)
	}
	return out
}

// String formats c safely without exposing raw certificate bytes.
func (c Config) String() string {
	appID := "<none>"
	if c.AppAppleID != nil {
		appID = strconv.FormatInt(*c.AppAppleID, 10)
	}
	return fmt.Sprintf("laravelappstore.Config{Environment:%s, BundleID:%q, AppAppleID:%s, MaxJWSBytes:%d, MaxBodyBytes:%d, HasCustomVerifier:%t}",
		c.Environment, c.BundleID, appID, c.MaxJWSBytes, c.MaxBodyBytes, c.Verifier != nil)
}

// GoString implements [fmt.GoStringer] safely.
func (c Config) GoString() string {
	return c.String()
}

// Format implements [fmt.Formatter] safely.
func (c Config) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(c.String()))
}

// LogValue implements [slog.LogValuer] safely.
func (c Config) LogValue() slog.Value {
	return slog.StringValue(c.String())
}

// MarshalText implements [encoding.TextMarshaler] safely.
func (c Config) MarshalText() ([]byte, error) {
	return []byte(c.String()), nil
}

// MarshalJSON implements [json.Marshaler] safely.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.String())
}
