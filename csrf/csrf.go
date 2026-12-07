// Package csrf refuses requests that another site makes a signed-in user's browser send (cross-site request
// forgery).
//
// It has two lines of defence:
//
//   - Requests that change state and come from another origin are refused by net/http.CrossOriginProtection, which
//     reads the Sec-Fetch-Site and Origin header fields that browsers set and scripts cannot forge.
//   - Requests that change state within a session must also carry the CSRF token of that session
//     ([github.com/polestorm/goauthgo/session.Session.CSRFToken]), in a form field or in a header field. Another
//     site cannot read the token, so it cannot send it. NIST SP 800-63B-4, section 5.1, requires this second
//     check; [Config.NoToken] turns it off.
//
// A request changes state when its method is anything but GET, HEAD or OPTIONS. The application must not change
// state in handlers of those three methods.
//
// # Where the token goes
//
// A form posts it as a hidden field:
//
//	<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
//
// HTMX sends it as a header field with every request of the page. In htmx 4 an attribute applies to the
// elements below it only when it is marked as inherited (checked with htmx 4.0.2 in a browser):
//
//	<body hx-headers:inherited='{"X-CSRF-Token": "{{.CSRFToken}}"}'>
//
// In htmx 2 attributes are inherited by default and the attribute is written hx-headers.
//
// The form field is read only from a body of the type application/x-www-form-urlencoded. A multipart form (a file
// upload) must send the header field, because this package does not parse multipart bodies: that would write
// uploaded files to disk. The token is never read from the query string.
//
// # Requests without a session
//
// A request without a session, such as the sign-in form itself, has no token to carry and is protected by the
// first line only.
package csrf

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// Code is the stable identifier of an error of this package.
type Code string

// The codes of all errors this package returns.
const (
	// CodeCrossOrigin: a request that changes state came from another origin.
	CodeCrossOrigin Code = "csrf-cross-origin"
	// CodeTokenMissing: a request that changes state within a session carries no CSRF token.
	CodeTokenMissing Code = "csrf-token-missing"
	// CodeTokenMismatch: the CSRF token of the request is not the token of its session.
	CodeTokenMismatch Code = "csrf-token-mismatch"
	// CodeFormInvalid: the form body in which the token was looked for is larger than the limit or malformed.
	CodeFormInvalid Code = "csrf-form-invalid"
	// CodeInvalid: the configuration is not usable.
	CodeInvalid Code = "csrf-invalid"
)

// Error is the error type of this package.
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description. It never contains a token.
	Message string
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "csrf: " + e.Message + " [" + string(e.Code) + "]"
}

func fail(code Code, message string) *Error { return &Error{Code: code, Message: message} }

// Defaults of [Config].
const (
	// DefaultFieldName is the name of the form field with the token.
	DefaultFieldName = "csrf_token"
	// DefaultHeaderName is the name of the header field with the token.
	DefaultHeaderName = "X-CSRF-Token"
	// DefaultMaxFormBytes is the largest form body that is read to find the token.
	DefaultMaxFormBytes = 1 << 20
)

// Config configures a [Protection]. The zero value is usable.
type Config struct {
	// TrustedOrigins are other origins, such as "https://sso.example.org", whose requests are not treated as
	// cross-origin. They still need the token when they act within a session.
	TrustedOrigins []string
	// FieldName is the name of the form field with the token. Empty means [DefaultFieldName].
	FieldName string
	// HeaderName is the name of the header field with the token. Empty means [DefaultHeaderName].
	HeaderName string
	// MaxFormBytes is the largest form body that is read to find the token; a larger one is refused. Zero means
	// [DefaultMaxFormBytes].
	MaxFormBytes int64
	// NoToken turns the token check off and leaves only the check of the origin. This departs from NIST SP
	// 800-63B-4, section 5.1; document the reason.
	NoToken bool
}

// Protection checks requests. It is safe for concurrent use.
type Protection struct {
	origin  *http.CrossOriginProtection
	field   string
	header  string
	max     int64
	noToken bool
}

// New returns a Protection. The error is an [*Error] with [CodeInvalid] when a trusted origin is not of the form
// scheme://host[:port], a name is not usable or the limit is negative.
func New(c Config) (*Protection, error) {
	p := &Protection{
		origin: http.NewCrossOriginProtection(), field: c.FieldName, header: c.HeaderName,
		max: c.MaxFormBytes, noToken: c.NoToken,
	}
	for _, o := range c.TrustedOrigins {
		if err := p.origin.AddTrustedOrigin(o); err != nil {
			return nil, fail(CodeInvalid, "a trusted origin is not of the form scheme://host[:port]")
		}
	}
	if p.field == "" {
		p.field = DefaultFieldName
	}
	if p.header == "" {
		p.header = DefaultHeaderName
	}
	if p.max == 0 {
		p.max = DefaultMaxFormBytes
	}
	if p.max < 0 || !token(p.header) || strings.ContainsAny(p.field, "&=;\r\n") {
		return nil, fail(CodeInvalid, "a field name or the size limit is not usable")
	}
	return p, nil
}

// token mówi, czy s jest poprawną nazwą pola nagłówka (RFC 9110 pkt 5.6.2).
func token(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`()<>@,;:\"/[]?={}`, c) >= 0 {
			return false
		}
	}
	return true
}

// FieldName returns the name of the form field with the token.
func (p *Protection) FieldName() string { return p.field }

// HeaderName returns the name of the header field with the token.
func (p *Protection) HeaderName() string { return p.header }

// Check reports whether the request may proceed. sessionToken is the CSRF token of the session of the request,
// or empty when the request has no session. Check returns nil, or an [*Error] with [CodeCrossOrigin],
// [CodeTokenMissing], [CodeTokenMismatch] or [CodeFormInvalid]; answer those with HTTP 403.
//
// Looking for the form field reads the body of a request of the type application/x-www-form-urlencoded, up to
// the limit; the handler finds the parsed form in r.PostForm as usual.
func (p *Protection) Check(r *http.Request, sessionToken string) error {
	if err := p.origin.Check(r); err != nil {
		return fail(CodeCrossOrigin, "a request that changes state came from another origin")
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	if sessionToken == "" || p.noToken {
		return nil
	}
	got := r.Header.Get(p.header)
	if got == "" {
		var err error
		if got, err = p.formToken(r); err != nil {
			return err
		}
	}
	if got == "" {
		return fail(CodeTokenMissing, "the request carries no CSRF token")
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(sessionToken)) != 1 {
		return fail(CodeTokenMismatch, "the CSRF token is not the token of the session")
	}
	return nil
}

// formToken czyta pole z tokenem z treści formularza application/x-www-form-urlencoded, z limitem rozmiaru.
func (p *Protection) formToken(r *http.Request) (string, error) {
	if r.PostForm == nil {
		ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
		if !strings.EqualFold(strings.TrimSpace(ct), "application/x-www-form-urlencoded") || r.Body == nil {
			return "", nil
		}
		r.Body = http.MaxBytesReader(nil, r.Body, p.max)
		if err := r.ParseForm(); err != nil {
			return "", fail(CodeFormInvalid, "the form body is too large or malformed")
		}
	}
	return r.PostForm.Get(p.field), nil
}
