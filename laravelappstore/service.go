package laravelappstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	laravel "go.laravel.com"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
)

// ErrNoApplicationContext reports that an App Store helper was invoked without
// a Laravel application context that installed [Package].
var ErrNoApplicationContext = errors.New("laravelappstore: App Store service requires a Laravel application context")

// ErrNotConfigured reports that App Store verifier settings (bundle ID or
// pre-built verifier) were not configured.
var ErrNotConfigured = errors.New("laravelappstore: App Store verifier is not configured")

// Service holds the application's shared [*appstore.Verifier] and webhook body
// cap (or any deferred non-production configuration error).
//
// Retrieve it from an application or request context with [From] or [TryFrom].
type Service struct {
	verifier     *appstore.Verifier
	maxBodyBytes int64
	err          error
}

// From returns the [*Service] installed on ctx's Laravel application. Like
// [laravel.ServicesOf], it panics if ctx carries no application that installed
// [Package].
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

// TryFrom returns the [*Service] installed on ctx's Laravel application, or
// `(nil, false)` when ctx has no application or [Package] was not installed.
func TryFrom(ctx context.Context) (svc *Service, ok bool) {
	if ctx == nil {
		return nil, false
	}
	defer func() {
		if recover() != nil {
			svc = nil
			ok = false
		}
	}()
	s := laravel.ServicesOf[*Service](ctx)
	if s == nil {
		return nil, false
	}
	return s, true
}

// ConfigError returns the deferred configuration error when the application
// booted outside production without App Store verifier settings, or
// [ErrNotConfigured] on a nil or zero-value Service, or nil when ready.
func (s *Service) ConfigError() error {
	if s == nil {
		return ErrNotConfigured
	}
	if s.err != nil {
		return s.err
	}
	if s.verifier == nil {
		return ErrNotConfigured
	}
	return nil
}

// Verifier returns the shared [*appstore.Verifier], or an error if the service
// was not configured.
func (s *Service) Verifier() (*appstore.Verifier, error) {
	if s == nil {
		return nil, ErrNotConfigured
	}
	if s.err != nil {
		return nil, s.err
	}
	if s.verifier == nil {
		return nil, ErrNotConfigured
	}
	return s.verifier, nil
}

// MaxBodyBytes returns the configured inclusive webhook body cap in bytes.
func (s *Service) MaxBodyBytes() int64 {
	if s == nil {
		return 0
	}
	return s.maxBodyBytes
}

// VerifyNotificationMiddleware returns a [*VerifyNotification] middleware bound
// to this service's verifier and body cap. If the service is unconfigured, the
// returned middleware fails closed with 500 Internal Server Error.
func (s *Service) VerifyNotificationMiddleware() *VerifyNotification {
	if s == nil || s.err != nil || s.verifier == nil {
		return NewVerifyNotification(nil)
	}
	return NewVerifyNotification(s.verifier).WithMaxBodyBytes(s.maxBodyBytes)
}

// String formats s safely.
func (s Service) String() string {
	return fmt.Sprintf("laravelappstore.Service{Ready:%t, MaxBodyBytes:%d}", s.verifier != nil && s.err == nil, s.maxBodyBytes)
}

// GoString implements [fmt.GoStringer] safely.
func (s Service) GoString() string {
	return s.String()
}

// Format implements [fmt.Formatter] safely.
func (s Service) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(s.String()))
}

// LogValue implements [slog.LogValuer] safely.
func (s Service) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// MarshalText implements [encoding.TextMarshaler] safely.
func (s Service) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// MarshalJSON implements [json.Marshaler] safely.
func (s Service) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}
