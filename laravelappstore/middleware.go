package laravelappstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"go.laravel.com/web"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
)

const (
	maxConsecutiveEmptyReads = 100

	msgBodyTooLarge     = "request body too large"
	msgInvalidEnvelope  = "invalid App Store notification envelope"
	msgInvalidSignature = "invalid App Store notification signature"
	msgInternalFailure  = "unable to verify App Store notification"
)

type verifiedNotificationKey struct{}

// VerifiedNotificationFrom returns the verified App Store Server Notification
// attached to ctx by [VerifyNotification], and reports whether one is present.
//
// Because [*web.Request] implements [context.Context], Laravel handlers can
// pass r directly:
//
//	note, ok := laravelappstore.VerifiedNotificationFrom(r)
func VerifiedNotificationFrom(ctx context.Context) (*appstore.VerifiedNotification, bool) {
	if ctx == nil {
		return nil, false
	}
	note, ok := ctx.Value(verifiedNotificationKey{}).(*appstore.VerifiedNotification)
	if !ok || note == nil {
		return nil, false
	}
	return note, true
}

// VerifyNotification is route middleware that reads an incoming App Store
// Server Notifications V2 JSON envelope up to an inclusive byte cap, verifies
// the outer JWS and all nested signed payloads against an [*appstore.Verifier],
// attaches the resulting [*appstore.VerifiedNotification] to the request
// context (accessible via [VerifiedNotificationFrom]), and restores the
// original transport body bytes on r.Body for archiving or inspection.
// Downstream business logic should always read the authenticated payload from
// [VerifiedNotificationFrom] rather than re-decoding r.Body.
//
// Construct it with [NewVerifyNotification] for an explicit [*appstore.Verifier],
// or [VerifyFromApp] (or `&laravelappstore.VerifyNotification{}`) to resolve the
// [*Service] registered by [Package] on the request's Laravel application.
//
// Pair this middleware with an HTTP server or reverse-proxy body-read deadline
// (such as `http.Server.ReadTimeout`) to bound slow or stalled clients.
//
// Rejected requests receive plain-text generic responses without internal
// diagnostic details:
//   - 413 Payload Too Large when the request body exceeds MaxBodyBytes or a
//     compact JWS exceeds the verifier's JWS byte cap
//   - 400 Bad Request when the body cannot be read, carries HTTP trailers, or
//     is not a valid `{"signedPayload":"..."}` envelope
//   - 401 Unauthorized when JWS signature, certificate chain, or claim
//     verification fails
//   - 500 Internal Server Error when the middleware is misconfigured or the
//     clock is before the Unix epoch
type VerifyNotification struct {
	explicitVerifier bool
	verifier         *appstore.Verifier
	hasMaxBody       bool
	maxBodyBytes     int64
	now              func() time.Time
}

// NewVerifyNotification constructs a [VerifyNotification] middleware bound to
// verifier with [DefaultMaxBodyBytes] and [time.Now] as the clock.
//
// Passing a nil verifier fails closed with 500 Internal Server Error on every
// request rather than falling back to an application service.
func NewVerifyNotification(verifier *appstore.Verifier) *VerifyNotification {
	return &VerifyNotification{
		explicitVerifier: true,
		verifier:         verifier,
		hasMaxBody:       true,
		maxBodyBytes:     DefaultMaxBodyBytes,
		now:              time.Now,
	}
}

// VerifyFromApp constructs a [VerifyNotification] middleware that resolves the
// [*Service] installed by [Package] on each request's Laravel application.
func VerifyFromApp() *VerifyNotification {
	return &VerifyNotification{
		now: time.Now,
	}
}

// WithMaxBodyBytes returns a copy of m with the inclusive request body cap set
// to limit bytes. A non-positive limit causes the middleware to fail closed
// with 500 Internal Server Error.
func (m *VerifyNotification) WithMaxBodyBytes(limit int64) *VerifyNotification {
	if m == nil {
		return nil
	}
	cp := *m
	cp.hasMaxBody = true
	cp.maxBodyBytes = limit
	return &cp
}

// WithClock returns a copy of m that reads verification time from now instead
// of [time.Now]. Passing nil restores [time.Now].
func (m *VerifyNotification) WithClock(now func() time.Time) *VerifyNotification {
	if m == nil {
		return nil
	}
	cp := *m
	if now == nil {
		cp.now = time.Now
	} else {
		cp.now = now
	}
	return &cp
}

// MaxBodyBytes returns the configured inclusive body byte cap, or
// [DefaultMaxBodyBytes] when unset on a zero-value middleware.
func (m *VerifyNotification) MaxBodyBytes() int64 {
	if m == nil {
		return 0
	}
	if !m.hasMaxBody {
		return DefaultMaxBodyBytes
	}
	return m.maxBodyBytes
}

// Handle implements [web.Middleware].
func (m *VerifyNotification) Handle(r *web.Request, next web.Next) *web.Response {
	if m == nil || r == nil || r.Request == nil || next == nil {
		return plainError(http.StatusInternalServerError, msgInternalFailure)
	}
	verified, body, status, msg := m.verifyHTTPRequest(r.Request)
	if status != 0 {
		return plainError(status, msg)
	}
	verifiedReq := r.WithContext(context.WithValue(r.Context(), verifiedNotificationKey{}, verified))
	verifiedReq.Body = io.NopCloser(bytes.NewReader(body))
	verifiedReq.ContentLength = int64(len(body))
	verifiedReq.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	return next(verifiedReq)
}

// WrapHTTP adapts m for standard [net/http] handlers.
func (m *VerifyNotification) WrapHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m == nil || r == nil || next == nil {
			writePlainError(w, http.StatusInternalServerError, msgInternalFailure)
			return
		}
		verified, body, status, msg := m.verifyHTTPRequest(r)
		if status != 0 {
			writePlainError(w, status, msg)
			return
		}
		req := r.Clone(context.WithValue(r.Context(), verifiedNotificationKey{}, verified))
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
		next.ServeHTTP(w, req)
	})
}

func (m VerifyNotification) resolve(ctx context.Context) (*appstore.Verifier, int64, bool) {
	if m.explicitVerifier {
		if m.verifier == nil || m.maxBodyBytes <= 0 {
			return nil, 0, false
		}
		return m.verifier, m.maxBodyBytes, true
	}

	svc, ok := TryFrom(ctx)
	if !ok {
		return nil, 0, false
	}
	v, err := svc.Verifier()
	if err != nil || v == nil {
		return nil, 0, false
	}
	capBytes := svc.MaxBodyBytes()
	if m.hasMaxBody {
		capBytes = m.maxBodyBytes
	}
	if capBytes <= 0 {
		return nil, 0, false
	}
	return v, capBytes, true
}

func (m VerifyNotification) verifyHTTPRequest(r *http.Request) (*appstore.VerifiedNotification, []byte, int, string) {
	verifier, maxBodyBytes, ok := m.resolve(r.Context())
	if !ok {
		return nil, nil, http.StatusInternalServerError, msgInternalFailure
	}

	body, status := readBoundedBody(r.Body, maxBodyBytes)
	if status != 0 {
		if status == http.StatusRequestEntityTooLarge {
			return nil, nil, status, msgBodyTooLarge
		}
		return nil, nil, status, msgInvalidEnvelope
	}

	// Reject requests carrying announced or Go-populated HTTP trailers.
	// Note: Go's net/http HTTP/2 server exposes only predeclared Trailer fields,
	// and Laravel's request copy may not observe unannounced HTTP/1.1 trailers.
	if len(r.Trailer) > 0 || hasHeaderFold(r.Header, "Trailer") {
		return nil, nil, http.StatusBadRequest, msgInvalidEnvelope
	}

	signedPayload, err := appstore.ParseNotificationEnvelope(body)
	if err != nil {
		return nil, nil, http.StatusBadRequest, msgInvalidEnvelope
	}

	clock := m.now
	if clock == nil {
		clock = time.Now
	}
	nowSecs := clock().UTC().Unix()
	if nowSecs < 0 {
		return nil, nil, http.StatusInternalServerError, msgInternalFailure
	}

	verified, err := verifier.VerifyNotificationAt(signedPayload, uint64(nowSecs))
	if err != nil {
		switch {
		case errors.Is(err, appstore.ErrInvalidClock), errors.Is(err, appstore.ErrInvalidTrustAnchors):
			return nil, nil, http.StatusInternalServerError, msgInternalFailure
		case errors.Is(err, appstore.ErrJWSTooLarge):
			return nil, nil, http.StatusRequestEntityTooLarge, msgBodyTooLarge
		default:
			return nil, nil, http.StatusUnauthorized, msgInvalidSignature
		}
	}

	return &verified, body, 0, ""
}

func plainError(status int, message string) *web.Response {
	return web.Text(message).WithStatus(status)
}

func writePlainError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, message)
}

func readBoundedBody(body io.ReadCloser, maxBytes int64) ([]byte, int) {
	if body == nil || body == http.NoBody {
		return nil, 0
	}
	defer body.Close()

	var payload []byte
	var buf [32 * 1024]byte
	emptyReads := 0
	for {
		n, err := body.Read(buf[:])
		if n > 0 {
			emptyReads = 0
			remaining := maxBytes - int64(len(payload))
			if int64(n) > remaining {
				return nil, http.StatusRequestEntityTooLarge
			}
			payload = append(payload, buf[:n]...)
		} else if err == nil {
			emptyReads++
			if emptyReads >= maxConsecutiveEmptyReads {
				return nil, http.StatusBadRequest
			}
			continue
		}
		if err == io.EOF {
			return payload, 0
		}
		if err != nil {
			if isBodyTooLargeError(err) {
				return nil, http.StatusRequestEntityTooLarge
			}
			return nil, http.StatusBadRequest
		}
	}
}

func isBodyTooLargeError(err error) bool {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return true
	}
	if webErr, ok := errors.AsType[*web.Error](err); ok && webErr.Status == http.StatusRequestEntityTooLarge {
		return true
	}
	return false
}

func hasHeaderFold(headers http.Header, name string) bool {
	for k, vals := range headers {
		if asciiEqualFold(k, name) && len(vals) > 0 {
			return true
		}
	}
	return false
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca := a[i]
		cb := b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// String formats m safely.
func (m VerifyNotification) String() string {
	return fmt.Sprintf("laravelappstore.VerifyNotification{ExplicitVerifier:%t, MaxBodyBytes:%d, Verifier:%v}",
		m.explicitVerifier, m.MaxBodyBytes(), m.verifier)
}

// GoString implements [fmt.GoStringer] safely.
func (m VerifyNotification) GoString() string {
	return m.String()
}

// Format implements [fmt.Formatter] safely.
func (m VerifyNotification) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(m.String()))
}

// LogValue implements [slog.LogValuer] safely.
func (m VerifyNotification) LogValue() slog.Value {
	return slog.StringValue(m.String())
}

// MarshalText implements [encoding.TextMarshaler] safely.
func (m VerifyNotification) MarshalText() ([]byte, error) {
	return []byte(m.String()), nil
}

// MarshalJSON implements [json.Marshaler] safely.
func (m VerifyNotification) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.String())
}
