// Package httpauth is the net/http middleware of the library: it finds the session of every request, refuses
// forged requests and sends visitors who are not signed in to the sign-in page.
//
//	auth, err := httpauth.New(httpauth.Config{Sessions: sessions})
//	mux.Handle("GET /documents", auth.Require(documents)) // signed-in users only
//	mux.Handle("GET /login", loginPage)                    // everyone
//	http.ListenAndServe(addr, auth.Handler(mux))           // every request goes through Handler
//
// [Auth.Handler] must wrap the whole application. For every request it loads the session, if there is one, and
// checks the request with the package csrf: a request that changes state is refused with 403 when it comes from
// another origin or lacks the CSRF token of its session. Handlers read the session with [Session].
//
// # HTMX
//
// A request made by HTMX (header field HX-Request: true) cannot follow a redirect to the sign-in page usefully:
// the page would be swapped into a fragment. [Auth.Require] therefore answers such a request with 401 and the
// header field HX-Redirect, which makes HTMX load the sign-in page in the whole window. Other GET and HEAD
// requests get a 303 redirect.
//
// Every error response has a fixed [Code]; [Config.Error] replaces the plain-text pages.
package httpauth

import (
	"context"
	"errors"
	"net/http"

	"github.com/polestorm/goauthgo/csrf"
	"github.com/polestorm/goauthgo/session"
)

// Code is the stable identifier of a refusal of this package.
type Code string

// The codes of all refusals of this package. Refusals of a forged request carry the codes of the package csrf.
const (
	// CodeSignInRequired: the page needs a signed-in user and the request has no valid session.
	CodeSignInRequired Code = "httpauth-sign-in-required"
	// CodeUnavailable: the session store failed, so the request could not be checked.
	CodeUnavailable Code = "httpauth-unavailable"
	// CodeInvalid: the configuration is not usable.
	CodeInvalid Code = "httpauth-invalid"
)

// Error is the error type of [New].
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description.
	Message string
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "httpauth: " + e.Message + " [" + string(e.Code) + "]"
}

// DefaultLoginURL is where visitors who are not signed in are sent.
const DefaultLoginURL = "/login"

// Config configures an [Auth]. Only Sessions is required.
type Config struct {
	// Sessions finds the session of a request.
	Sessions *session.Manager
	// CSRF checks requests that change state. Nil means the default protection of the package csrf.
	CSRF *csrf.Protection
	// LoginURL is the path of the sign-in page, on this site. Empty means [DefaultLoginURL].
	LoginURL string
	// Error writes the response when a request is refused: status is the HTTP status and code the fixed code
	// (one of this package or of the package csrf). Nil means a short plain-text response.
	Error func(w http.ResponseWriter, r *http.Request, status int, code string)
}

// Auth is the middleware. It is safe for concurrent use.
type Auth struct {
	sessions *session.Manager
	csrf     *csrf.Protection
	login    string
	refuse   func(w http.ResponseWriter, r *http.Request, status int, code string)
}

// New returns an Auth. The error is an [*Error] with [CodeInvalid] when Sessions is missing or LoginURL is not a
// path on this site.
func New(c Config) (*Auth, error) {
	if c.Sessions == nil {
		return nil, &Error{Code: CodeInvalid, Message: "the configuration has no session manager"}
	}
	if c.LoginURL == "" {
		c.LoginURL = DefaultLoginURL
	}
	// ścieżka na tej witrynie: zaczyna się jednym ukośnikiem; „//host” i „/\host” przeglądarka czyta jak adres
	// innej witryny
	if c.LoginURL[0] != '/' || len(c.LoginURL) > 1 && (c.LoginURL[1] == '/' || c.LoginURL[1] == '\\') || hasControl(c.LoginURL) {
		return nil, &Error{Code: CodeInvalid, Message: "the sign-in URL must be a path on this site"}
	}
	if c.CSRF == nil {
		p, err := csrf.New(csrf.Config{})
		if err != nil {
			return nil, &Error{Code: CodeInvalid, Message: "the default CSRF protection could not be created"}
		}
		c.CSRF = p
	}
	a := &Auth{sessions: c.Sessions, csrf: c.CSRF, login: c.LoginURL, refuse: c.Error}
	if a.refuse == nil {
		a.refuse = plain
	}
	return a, nil
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func plain(w http.ResponseWriter, _ *http.Request, status int, code string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	w.Write([]byte(http.StatusText(status) + " [" + code + "]\n"))
}

type contextKey struct{}

// Session returns the session of the request, or nil when the visitor is not signed in. It works in handlers
// behind [Auth.Handler].
func Session(r *http.Request) *session.Session {
	s, _ := r.Context().Value(contextKey{}).(*session.Session)
	return s
}

// Handler wraps the whole application. For every request it loads the session and checks the request against
// forgery; then it calls next with the session in the context of the request. It answers 403 to a forged
// request and 503 when the session store fails. Responses to signed-in users are marked Cache-Control: no-store.
func (a *Auth) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := a.sessions.Load(r.Context(), r)
		var se *session.Error
		if err != nil && (!errors.As(err, &se) || se.Code != session.CodeNone && se.Code != session.CodeExpired) {
			a.refuse(w, r, http.StatusServiceUnavailable, string(CodeUnavailable))
			return
		}
		token := ""
		if s != nil {
			token = s.CSRFToken
		}
		if err := a.csrf.Check(r, token); err != nil {
			code := "csrf"
			var ce *csrf.Error
			if errors.As(err, &ce) {
				code = string(ce.Code)
			}
			a.refuse(w, r, http.StatusForbidden, code)
			return
		}
		if s != nil {
			w.Header().Set("Cache-Control", "no-store")
			r = r.WithContext(context.WithValue(r.Context(), contextKey{}, s))
		}
		next.ServeHTTP(w, r)
	})
}

// Require wraps a handler that needs a signed-in user. A request without a valid session does not reach next:
// a request made by HTMX gets 401 with the header field HX-Redirect set to the sign-in page, another GET or HEAD
// request gets a 303 redirect to it, and any other request gets 401. Require works behind [Auth.Handler].
func (a *Auth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Session(r) != nil {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		switch {
		case r.Header.Get("HX-Request") == "true":
			w.Header().Set("HX-Redirect", a.login)
			a.refuse(w, r, http.StatusUnauthorized, string(CodeSignInRequired))
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			http.Redirect(w, r, a.login, http.StatusSeeOther)
		default:
			a.refuse(w, r, http.StatusUnauthorized, string(CodeSignInRequired))
		}
	})
}
