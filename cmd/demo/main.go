// Command demo is the demonstration application of goauthgo: a server-rendered net/http application with local
// accounts that the end-to-end tests and the OWASP ZAP scan run against (criteria K3 and K8, ADR 0001).
//
// It signs a user in with a password through flow.Login, with limits on failed attempts, keeps the session in a
// cookie, protects the pages of the account, refuses forged requests and shows one HTMX interaction. On the
// account page the user sets up an authenticator application with backup codes, confirms their identity before
// a sample signature, changes the password and sees and ends the sessions of the account. A forgotten password
// is reset with a link; the demo has no mail, so it writes the link to its log, which a real application must
// never do.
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

	"github.com/polestorm/goauthgo/event"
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
	htmx []byte // treść htmx.min.js albo nil
	// sendReset zastępuje w testach wypisanie odnośnika resetu w dzienniku
	sendReset func(m flow.ResetMessage)
	password  string          // hasło konta demonstracyjnego
	params    password.Params // zero: parametry domyślne
}

type app struct {
	accounts *memstore.Store
	hasher   *password.Hasher
	sessions *session.Manager
	flow     *flow.Flow
	htmx     []byte
	pings    atomic.Int64
	// sendReset dostaje wiadomość z tokenem resetu; demo wypisuje odnośnik w dzienniku zamiast wysyłać pocztę
	sendReset func(m flow.ResetMessage)
}

// newApp buduje całą aplikację: konto demonstracyjne, trasy, pośrednik uwierzytelniania i nagłówki odpowiedzi.
func newApp(c config) (http.Handler, error) {
	ctx := context.Background()
	a := &app{accounts: memstore.New(), htmx: c.htmx, sendReset: c.sendReset}
	if a.sendReset == nil {
		a.sendReset = func(m flow.ResetMessage) {
			// tylko demo: prawdziwa aplikacja wysyła odnośnik właścicielowi i nigdy go nie loguje
			log.Printf("password reset for %s: open /reset/new?token=%s (works until %s)", m.Login, m.Token, m.ExpiresAt.Format("15:04:05"))
		}
	}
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
	events := func(_ context.Context, e event.Event) error {
		log.Printf("event %s account=%q session=%q address=%q reason=%q detail=%q", e.Code, e.AccountID, e.SessionID, e.Address, e.Reason, e.Detail)
		return nil
	}
	if a.sessions, err = session.New(session.Config{Store: a.accounts, Expired: flow.SessionExpired(events, nil)}); err != nil {
		return nil, err
	}
	limiter, err := throttle.New(throttle.Config{Store: a.accounts})
	if err != nil {
		return nil, err
	}
	if a.flow, err = flow.New(ctx, flow.Config{
		Accounts: a.accounts, Hasher: a.hasher, Limiter: limiter, Sessions: a.sessions,
		NormalizeLogin: func(login string) string { return strings.ToLower(strings.TrimSpace(login)) },
		Factors:        a.accounts, Issuer: "goauthgo demo",
		Events: events, Resets: a.accounts,
		SendReset: func(_ context.Context, m flow.ResetMessage) error { a.sendReset(m); return nil },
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
	mux.Handle("POST /account/totp/enroll", auth.Require(http.HandlerFunc(a.totpEnroll)))
	mux.Handle("POST /account/totp/confirm", auth.Require(http.HandlerFunc(a.totpConfirm)))
	mux.Handle("POST /account/totp/disable", auth.Require(http.HandlerFunc(a.totpDisable)))
	mux.Handle("POST /account/reauth", auth.Require(http.HandlerFunc(a.reauth)))
	mux.Handle("POST /sign", auth.Require(http.HandlerFunc(a.sign)))
	mux.Handle("POST /account/password", auth.Require(http.HandlerFunc(a.changePassword)))
	mux.Handle("POST /account/sessions/end", auth.Require(http.HandlerFunc(a.endSession)))
	mux.Handle("POST /account/sessions/end-others", auth.Require(http.HandlerFunc(a.endOthers)))
	mux.HandleFunc("GET /reset", func(w http.ResponseWriter, _ *http.Request) { render(w, http.StatusOK, "reset", nil) })
	mux.HandleFunc("POST /reset/request", a.resetRequest)
	mux.HandleFunc("GET /reset/new", func(w http.ResponseWriter, r *http.Request) {
		render(w, http.StatusOK, "newpassword", map[string]any{"Token": r.URL.Query().Get("token")})
	})
	mux.HandleFunc("POST /reset", a.resetPassword)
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
		if r.TLS != nil {
			// tylko po HTTPS: przeglądarka ignoruje ten nagłówek w odpowiedzi po HTTP
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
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
</body>
</html>{{end}}

{{define "login"}}{{template "head"}}
<body>
<h1>Sign in</h1>
{{if .Failed}}<p role="alert">The e-mail address or the password is not right.</p>{{end}}
{{if .Busy}}<p role="alert">The server is busy. Try again in a moment.</p>{{end}}
{{if .Wait}}<p role="alert">Too many failed attempts. Try again in {{.Wait}} seconds.</p>{{end}}
{{if .Locked}}<p role="alert">Too many failed attempts. The password or the code is locked until it is reset.</p>{{end}}
{{if .NeedCode}}<p role="alert">This account has a second factor. Type the password again together with the code from your authenticator application or a backup code.</p>{{end}}
{{if .BadCode}}<p role="alert">The code is not right or was already used.</p>{{end}}
<form method="post" action="/login">
<p><label>E-mail <input type="email" name="login" autocomplete="username" required></label></p>
<p><label>Password <input type="password" name="password" autocomplete="current-password" required></label></p>
<p><label>Code (only with a second factor) <input type="text" name="code" autocomplete="one-time-code" inputmode="numeric"></label></p>
<p><button type="submit">Sign in</button></p>
</form>
<p><a href="/reset">Forgot the password?</a></p>
</body>
</html>{{end}}

{{define "account"}}{{template "head"}}
<body hx-headers:inherited='{"X-CSRF-Token": "{{.CSRFToken}}"}'>
<h1>Your account</h1>
<p>Signed in as <strong>{{.Login}}</strong> with: {{.Method}}. The session ends at {{.Expires}} if you do nothing.</p>
{{if .HTMX}}<p><button hx-post="/account/ping" hx-target="#pong" hx-swap="innerHTML">Ask the server</button> <span id="pong"></span></p>
<script src="/static/htmx.min.js"></script>
{{else}}<p>htmx.min.js was not fetched, so the HTMX button is off.</p>{{end}}
{{if .Notice}}<p role="alert">{{.Notice}}</p>{{end}}
{{if .TOTP.Enabled}}<p>Second factor: on, {{.TOTP.BackupCodes}} backup codes left.</p>
<form method="post" action="/account/totp/disable"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><button type="submit">Turn the second factor off</button></form>
{{else}}<p>Second factor: off.</p>
<form method="post" action="/account/totp/enroll"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><button type="submit">Set up an authenticator application</button></form>{{end}}
<h2>Confirm it is you</h2>
<p>Changes of the second factor need a sign-in or a confirmation from the last ten minutes. Signing the sample record asks for the password every time.</p>
<form method="post">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<p><label>Password <input type="password" name="password" autocomplete="current-password" required></label></p>
{{if .TOTP.Enabled}}<p><label>Code <input type="text" name="code" autocomplete="one-time-code"></label></p>{{end}}
<p><button type="submit" formaction="/account/reauth">Confirm</button> <button type="submit" formaction="/sign">Sign the sample record</button></p>
</form>
<h2>Change the password</h2>
<form method="post" action="/account/password">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<p><label>Current password <input type="password" name="current" autocomplete="current-password" required></label></p>
<p><label>New password (at least 15 characters, or 8 with a second factor) <input type="password" name="next" autocomplete="new-password" required></label></p>
<p><button type="submit">Change the password</button></p>
</form>
<h2>Sessions</h2>
<ul>
{{range .Sessions}}<li>signed in at {{.Since}} from {{.Address}}, last seen at {{.Seen}}{{if .Current}} (this session){{else}}
<form method="post" action="/account/sessions/end"><input type="hidden" name="csrf_token" value="{{$.CSRFToken}}"><input type="hidden" name="id" value="{{.ID}}"><button type="submit">End</button></form>{{end}}</li>
{{end}}</ul>
<form method="post" action="/account/sessions/end-others"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><button type="submit">End all other sessions</button></form>
<form method="post" action="/logout">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<button type="submit">Sign out</button>
</form>
</body>
</html>{{end}}

{{define "reset"}}{{template "head"}}
<body>
<h1>Reset the password</h1>
{{if .Asked}}<p role="status">If the address has an account, a message with a link is on its way. The demo writes the link to its log.</p>{{end}}
{{if .Wait}}<p role="alert">Too many requests. Try again in {{.Wait}} seconds.</p>{{end}}
<form method="post" action="/reset/request">
<p><label>E-mail <input type="email" name="login" autocomplete="username" required></label></p>
<p><button type="submit">Send the link</button></p>
</form>
<p><a href="/login">Back to sign-in</a></p>
</body>
</html>{{end}}

{{define "newpassword"}}{{template "head"}}
<body>
<h1>Set a new password</h1>
{{if .Notice}}<p role="alert">{{.Notice}}</p>{{end}}
{{if .Done}}<p role="status">The password is changed and every session of the account is ended. <a href="/login">Sign in</a></p>
{{else}}<form method="post" action="/reset">
<input type="hidden" name="token" value="{{.Token}}">
<p><label>New password (at least 15 characters, or 8 with a second factor) <input type="password" name="next" autocomplete="new-password" required></label></p>
<p><label>Code (only with a second factor) <input type="text" name="code" autocomplete="one-time-code"></label></p>
<p><button type="submit">Set the password</button></p>
</form>{{end}}
</body>
</html>{{end}}

{{define "enroll"}}{{template "head"}}
<body>
<h1>Set up an authenticator application</h1>
<p>Add this account to the application by its address (as a QR code) or by typing the secret:</p>
<p><code id="otpauth">{{.URI}}</code></p>
<p>Secret: <code id="secret">{{.Secret}}</code></p>
<form method="post" action="/account/totp/confirm">
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<p><label>Code shown by the application <input type="text" name="code" autocomplete="one-time-code" inputmode="numeric" required></label></p>
<p><button type="submit">Confirm</button></p>
</form>
</body>
</html>{{end}}

{{define "codes"}}{{template "head"}}
<body>
<h1>Backup codes</h1>
<p>The second factor is on. Keep these codes somewhere safe; each works once instead of the code from the application. They are shown only now.</p>
<ul>{{range .Codes}}<li><code>{{.}}</code></li>{{end}}</ul>
<p><a href="/account">Back to your account</a></p>
</body>
</html>{{end}}

{{define "signed"}}{{template "head"}}
<body>
<h1>Signed</h1>
<p>The sample record was signed by account <code>{{.AccountID}}</code>, confirmed with: {{.Method}}, at {{.At}}, in session <code>{{.SessionID}}</code>.</p>
<p>A real application hands this confirmation to its signing code, for example gosigngo through the adapter in <code>adapters/gosigngo</code>.</p>
<p><a href="/account">Back to your account</a></p>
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
	render(w, http.StatusOK, "home", map[string]any{"Signed": httpauth.Session(r) != nil})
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
	_, err := a.flow.Login(r.Context(), w, r, flow.Credentials{
		Login: r.PostFormValue("login"), Password: r.PostFormValue("password"), Code: r.PostFormValue("code"),
	})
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
	case fe.Code == flow.CodeSecondFactor:
		render(w, http.StatusUnauthorized, "login", map[string]any{"NeedCode": true})
	case fe.Code == flow.CodeCodeFailed:
		render(w, http.StatusUnauthorized, "login", map[string]any{"BadCode": true})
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
	a.accountPage(w, r, http.StatusOK, "")
}

func (a *app) accountPage(w http.ResponseWriter, r *http.Request, status int, notice string) {
	s := httpauth.Session(r)
	acc, err := a.accounts.Account(r.Context(), s.AccountID)
	if err != nil {
		http.Error(w, "the account could not be read", http.StatusServiceUnavailable)
		return
	}
	second, err := a.flow.SecondFactorOf(r.Context(), s.AccountID)
	if err != nil {
		http.Error(w, "the account could not be read", http.StatusServiceUnavailable)
		return
	}
	list, err := a.flow.Sessions(r.Context(), s)
	if err != nil {
		http.Error(w, "the sessions could not be read", http.StatusServiceUnavailable)
		return
	}
	type row struct {
		ID, Since, Seen, Address string
		Current                  bool
	}
	var rows []row
	for _, o := range list {
		rows = append(rows, row{o.ID, o.AuthenticatedAt.Format("15:04:05"), o.LastSeenAt.Format("15:04:05"), o.Address, o.ID == s.ID})
	}
	render(w, status, "account", map[string]any{
		"Login": acc.Login, "Method": s.Method, "Expires": s.ExpiresAt.Format("15:04:05"),
		"CSRFToken": s.CSRFToken, "HTMX": a.htmx != nil, "TOTP": second, "Notice": notice, "Sessions": rows,
	})
}

// notice zamienia odmowę operacji na drugim składniku na komunikat strony konta.
func (a *app) notice(w http.ResponseWriter, r *http.Request, err error) {
	var pe *password.Error
	if errors.As(err, &pe) {
		a.accountPage(w, r, http.StatusConflict, "The new password is not accepted: "+pe.Message+".")
		return
	}
	var fe *flow.Error
	if !errors.As(err, &fe) {
		http.Error(w, "the operation failed", http.StatusInternalServerError)
		return
	}
	text := map[flow.Code]string{
		flow.CodeReauth:          "Confirm it is you first: this needs a sign-in or a confirmation from the last ten minutes.",
		flow.CodeFailed:          "The password is not right.",
		flow.CodeSecondFactor:    "Type the code from your authenticator application as well.",
		flow.CodeBusy:            "The server is busy. Try again in a moment.",
		flow.CodeCodeFailed:      "The code is not right. Set up the application again.",
		flow.CodeTOTPEnabled:     "The second factor is already on.",
		flow.CodeTOTPNotEnrolled: "Start the set-up first.",
		flow.CodeWait:            "Too many failed attempts. Wait a moment.",
		flow.CodeLocked:          "Too many failed attempts.",
	}[fe.Code]
	if fe.Code == flow.CodeReauthEnded {
		// sesja została zakończona: strona konta już się nie wyświetli
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if text == "" {
		http.Error(w, "the operation is not possible at the moment", http.StatusServiceUnavailable)
		return
	}
	a.accountPage(w, r, http.StatusConflict, text)
}

func (a *app) totpEnroll(w http.ResponseWriter, r *http.Request) {
	s := httpauth.Session(r)
	e, err := a.flow.EnrollTOTP(r.Context(), s)
	if err != nil {
		a.notice(w, r, err)
		return
	}
	render(w, http.StatusOK, "enroll", map[string]any{"URI": e.URI, "Secret": e.Secret, "CSRFToken": s.CSRFToken})
}

func (a *app) totpConfirm(w http.ResponseWriter, r *http.Request) {
	codes, err := a.flow.ConfirmTOTP(r.Context(), w, r, httpauth.Session(r), r.PostFormValue("code"))
	if err != nil {
		a.notice(w, r, err)
		return
	}
	render(w, http.StatusOK, "codes", map[string]any{"Codes": codes})
}

func (a *app) totpDisable(w http.ResponseWriter, r *http.Request) {
	if err := a.flow.DisableTOTP(r.Context(), httpauth.Session(r)); err != nil {
		a.notice(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// reauth odnawia sesję po ponownym podaniu hasła (i kodu, gdy konto ma drugi składnik).
func (a *app) reauth(w http.ResponseWriter, r *http.Request) {
	c := flow.Credentials{Password: r.PostFormValue("password"), Code: r.PostFormValue("code")}
	if _, err := a.flow.Reauthenticate(r.Context(), w, r, c); err != nil {
		a.notice(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// sign pokazuje potwierdzenie tożsamości przed pojedynczą czynnością; samego podpisu demo nie składa.
func (a *app) sign(w http.ResponseWriter, r *http.Request) {
	cred := flow.Credentials{Password: r.PostFormValue("password"), Code: r.PostFormValue("code")}
	c, err := a.flow.ConfirmIdentity(r.Context(), httpauth.Session(r), cred, flow.AllComponents)
	if err != nil {
		a.notice(w, r, err)
		return
	}
	render(w, http.StatusOK, "signed", map[string]any{
		"AccountID": c.AccountID, "Method": c.Method, "At": c.At.Format("15:04:05"), "SessionID": c.SessionID,
	})
}

// ping to jedyna operacja HTMX: fragment HTML z licznikiem.
func (a *app) ping(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "pong", map[string]any{"N": a.pings.Add(1), "At": time.Now().Format("15:04:05")})
}

// changePassword zmienia hasło po podaniu bieżącego; odmowę polityki haseł pokazuje słowami biblioteki.
func (a *app) changePassword(w http.ResponseWriter, r *http.Request) {
	if err := a.flow.ChangePassword(r.Context(), httpauth.Session(r), r.PostFormValue("current"), r.PostFormValue("next")); err != nil {
		a.notice(w, r, err)
		return
	}
	a.accountPage(w, r, http.StatusOK, "The password is changed.")
}

func (a *app) endSession(w http.ResponseWriter, r *http.Request) {
	if _, err := a.flow.EndSession(r.Context(), httpauth.Session(r), r.PostFormValue("id")); err != nil {
		a.notice(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (a *app) endOthers(w http.ResponseWriter, r *http.Request) {
	if _, err := a.flow.EndOtherSessions(r.Context(), httpauth.Session(r)); err != nil {
		a.notice(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// resetRequest przyjmuje prośbę o reset; odpowiedź jest ta sama dla adresu z kontem i bez konta.
func (a *app) resetRequest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	err := a.flow.RequestReset(r.Context(), r, r.PostFormValue("login"))
	var fe *flow.Error
	switch {
	case err == nil:
		render(w, http.StatusOK, "reset", map[string]any{"Asked": true})
	case errors.As(err, &fe) && fe.Code == flow.CodeWait:
		seconds := int(fe.RetryAfter/time.Second) + 1
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		render(w, http.StatusTooManyRequests, "reset", map[string]any{"Wait": seconds})
	default:
		http.Error(w, "the request could not be taken", http.StatusServiceUnavailable)
	}
}

// resetPassword ustawia nowe hasło tokenem z odnośnika.
func (a *app) resetPassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	token := r.PostFormValue("token")
	err := a.flow.ResetPassword(r.Context(), r, token, r.PostFormValue("next"), r.PostFormValue("code"))
	if err == nil {
		render(w, http.StatusOK, "newpassword", map[string]any{"Done": true})
		return
	}
	notice := "The link does not work any more. Ask for a new one."
	var fe *flow.Error
	var pe *password.Error
	switch {
	case errors.As(err, &pe):
		notice = "The new password is not accepted: " + pe.Message + "."
	case !errors.As(err, &fe):
	case fe.Code == flow.CodeSecondFactor || fe.Code == flow.CodeCodeFailed:
		notice = "This account has a second factor: type the code from your authenticator application or a backup code."
	case fe.Code == flow.CodeWait || fe.Code == flow.CodeLocked:
		notice = "Too many failed attempts. Wait a moment."
	case fe.Code == flow.CodeBusy || fe.Code == flow.CodeUnavailable:
		notice = "The server is busy. Try again in a moment."
	}
	render(w, http.StatusConflict, "newpassword", map[string]any{"Token": token, "Notice": notice})
}
