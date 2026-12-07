// Command demo is the demonstration application of goauthgo: a server-rendered net/http application with local
// accounts that the end-to-end tests and the OWASP ZAP scan run against (criteria K3 and K8, ADR 0001).
//
// As of stage 5 it signs a user in with a password through flow.Login, with limits on failed attempts, keeps the
// session in a cookie, protects the pages of the account, refuses forged requests and shows one HTMX
// interaction. TOTP, password reset and signing arrive with their stages (docs/roadmap.md); their routes answer 501 until then.
//
// Usage:
//
//	go -C tools/fetch run . -root ../..     # once: fetches htmx.min.js (ADR 0006)
//	go run ./cmd/demo -addr 127.0.0.1:8080
//
// The demo creates one account, demo@example.org, with a random password that it prints at start. It keeps
// everything in memory and is not meant to be deployed. The session cookie is marked Secure: use -cert and -key
// to serve HTTPS, or a browser that treats http://127.0.0.1 as a secure origin (Chrome and Firefox do).
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"html/template"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/polestorm/goauthgo/flow"
	"github.com/polestorm/goauthgo/httpauth"
	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
)

const demoLogin = "demo@example.org"

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "address to listen on")
	htmxPath := flag.String("htmx", "testdata/fetched/htmx/htmx.min.js", "path of htmx.min.js (fetched by tools/fetch)")
	cert := flag.String("cert", "", "TLS certificate file; with -key the demo serves HTTPS")
	key := flag.String("key", "", "TLS key file")
	flag.Parse()

	htmx, err := os.ReadFile(*htmxPath)
	if err != nil {
		log.Printf("htmx.min.js not found (%v); the HTMX part of the account page is off. Fetch it: go -C tools/fetch run . -root ../..", err)
	}
	raw := make([]byte, 15)
	rand.Read(raw)
	pw := base64.RawURLEncoding.EncodeToString(raw)
	handler, err := newApp(config{htmx: htmx, password: pw})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Printf("goauthgo demo: sign in as %s with the password %s", demoLogin, pw)
	if *cert != "" && *key != "" {
		log.Printf("listening on https://%s", *addr)
		log.Fatal(srv.ListenAndServeTLS(*cert, *key))
	}
	log.Printf("listening on http://%s", *addr)
	log.Fatal(srv.ListenAndServe())
}

// config to wszystko, co aplikacja dostaje z zewnątrz.
type config struct {
	htmx     []byte          // treść htmx.min.js albo nil
	password string          // hasło konta demonstracyjnego
	params   password.Params // zero: parametry domyślne
}

type app struct {
	accounts *memstore.Store
	hasher   *password.Hasher
	sessions *session.Manager
	flow     *flow.Flow
	htmx     []byte
	pings    atomic.Int64
}

// pendingRoutes to strony, które powstaną w kolejnych etapach; do tego czasu odpowiadają 501 z numerem etapu.
var pendingRoutes = []struct {
	pattern string
	stage   int
}{
	{"POST /account/password", 7},
	{"POST /account/totp", 6},
	{"POST /reset", 7},
	{"POST /sign", 8},
}

// newApp buduje całą aplikację: konto demonstracyjne, trasy, pośrednik uwierzytelniania i nagłówki odpowiedzi.
func newApp(c config) (http.Handler, error) {
	ctx := context.Background()
	a := &app{accounts: memstore.New(), htmx: c.htmx}
	var err error
	if a.hasher, err = password.NewHasher(password.Config{Params: c.params}); err != nil {
		return nil, err
	}
	hash, err := a.hasher.Hash(ctx, c.password)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if err := a.accounts.CreateAccount(ctx, store.Account{
		ID: "demo-account", Login: demoLogin, PasswordHash: hash, State: store.StateActive, CreatedAt: now, PasswordChangedAt: now,
	}); err != nil {
		return nil, err
	}
	if a.sessions, err = session.New(session.Config{Store: a.accounts}); err != nil {
		return nil, err
	}
	limiter, err := throttle.New(throttle.Config{Store: a.accounts})
	if err != nil {
		return nil, err
	}
	if a.flow, err = flow.New(ctx, flow.Config{
		Accounts: a.accounts, Hasher: a.hasher, Limiter: limiter, Sessions: a.sessions,
		NormalizeLogin: func(login string) string { return strings.ToLower(strings.TrimSpace(login)) },
	}); err != nil {
		return nil, err
	}
	auth, err := httpauth.New(httpauth.Config{Sessions: a.sessions})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /static/htmx.min.js", a.script)
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("POST /logout", a.logout)
	mux.Handle("GET /account", auth.Require(http.HandlerFunc(a.account)))
	mux.Handle("POST /account/ping", auth.Require(http.HandlerFunc(a.ping)))
	for _, r := range pendingRoutes {
		mux.Handle(r.pattern, auth.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "not implemented yet", http.StatusNotImplemented)
		})))
	}
	return securityHeaders(auth.Handler(mux)), nil
}

// securityHeaders ustawia nagłówki, bez których skan ZAP zgłasza ostrzeżenia; czy taki pośrednik trafi do
// biblioteki, rozstrzyga pytanie otwarte 4.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

var pages = template.Must(template.New("pages").Parse(`
{{define "head"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>goauthgo demo</title>
</head>{{end}}

{{define "home"}}{{template "head"}}
<body>
<h1>goauthgo demo</h1>
{{if .Signed}}<p>Signed in. <a href="/account">Your account</a></p>
{{else}}<p>Not signed in. <a href="/login">Sign in</a></p>{{end}}
<p>Not built yet:</p>
<ul>
{{range .Pending}}<li><code>{{.Pattern}}</code>: stage {{.Stage}}</li>
{{end}}</ul>
</body>
</html>{{end}}

{{define "login"}}{{template "head"}}
<body>
<h1>Sign in</h1>
{{if .Failed}}<p role="alert">The e-mail address or the password is not right.</p>{{end}}
{{if .Busy}}<p role="alert">The server is busy. Try again in a moment.</p>{{end}}
{{if .Wait}}<p role="alert">Too many failed attempts. Try again in {{.Wait}} seconds.</p>{{end}}
{{if .Locked}}<p role="alert">Too many failed attempts. The password is locked until it is reset.</p>{{end}}
<form method="post" action="/login">
<p><label>E-mail <input type="email" name="login" autocomplete="username" required></label></p>
<p><label>Password <input type="password" name="password" autocomplete="current-password" required></label></p>
<p><button type="submit">Sign in</button></p>
</form>
</body>
</html>{{end}}

{{define "account"}}{{template "head"}}
<body hx-headers:inherited='{"X-CSRF-Token": "{{.CSRFToken}}"}'>
<h1>Your account</h1>
<p>Signed in as <strong>{{.Login}}</strong> with: {{.Method}}. The session ends at {{.Expires}} if you do nothing.</p>
{{if .HTMX}}<p><button hx-post="/account/ping" hx-target="#pong" hx-swap="innerHTML">Ask the server</button> <span id="pong"></span></p>
<script src="/static/htmx.min.js"></script>
{{else}}<p>htmx.min.js was not fetched, so the HTMX button is off.</p>{{end}}
<form method="post" action="/logout">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<button type="submit">Sign out</button>
</form>
</body>
</html>{{end}}

{{define "pong"}}answer {{.N}} at {{.At}}{{end}}
`))

func render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("page %s: %v", name, err)
	}
}

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	type row struct {
		Pattern string
		Stage   int
	}
	var rows []row
	for _, p := range pendingRoutes {
		rows = append(rows, row{p.pattern, p.stage})
	}
	render(w, http.StatusOK, "home", map[string]any{"Signed": httpauth.Session(r) != nil, "Pending": rows})
}

func (a *app) script(w http.ResponseWriter, _ *http.Request) {
	if a.htmx == nil {
		http.Error(w, "htmx.min.js was not fetched", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(a.htmx)
}

func (a *app) loginPage(w http.ResponseWriter, r *http.Request) {
	if httpauth.Session(r) != nil {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	render(w, http.StatusOK, "login", nil)
}

// login oddaje logowanie bibliotece (flow.Login): ograniczanie prób, sprawdzenie hasła, sesja. Odpowiedź na złe
// hasło i na nieznany adres jest ta sama.
func (a *app) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	_, err := a.flow.Login(r.Context(), w, r, r.PostFormValue("login"), r.PostFormValue("password"))
	var fe *flow.Error
	switch {
	case err == nil:
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	case !errors.As(err, &fe):
		http.Error(w, "signing in failed", http.StatusInternalServerError)
	case fe.Code == flow.CodeWait:
		seconds := int(fe.RetryAfter/time.Second) + 1
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		render(w, http.StatusTooManyRequests, "login", map[string]any{"Wait": seconds})
	case fe.Code == flow.CodeLocked:
		render(w, http.StatusTooManyRequests, "login", map[string]any{"Locked": true})
	case fe.Code == flow.CodeBusy || fe.Code == flow.CodeUnavailable:
		render(w, http.StatusServiceUnavailable, "login", map[string]any{"Busy": true})
	default:
		render(w, http.StatusUnauthorized, "login", map[string]any{"Failed": true})
	}
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if err := a.flow.Logout(r.Context(), w, r); err != nil {
		http.Error(w, "the session could not be ended", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) account(w http.ResponseWriter, r *http.Request) {
	s := httpauth.Session(r)
	acc, err := a.accounts.Account(r.Context(), s.AccountID)
	if err != nil {
		http.Error(w, "the account could not be read", http.StatusServiceUnavailable)
		return
	}
	render(w, http.StatusOK, "account", map[string]any{
		"Login": acc.Login, "Method": s.Method, "Expires": s.ExpiresAt.Format("15:04:05"),
		"CSRFToken": s.CSRFToken, "HTMX": a.htmx != nil,
	})
}

// ping to jedyna operacja HTMX: fragment HTML z licznikiem.
func (a *app) ping(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "pong", map[string]any{"N": a.pings.Add(1), "At": time.Now().Format("15:04:05")})
}
