package httpauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/csrf"
	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
)

var ctx = context.Background()

type fixture struct {
	t        testing.TB
	sessions *session.Manager
	app      http.Handler
	now      time.Time
	down     bool
	reached  []string // które handlery dostały żądanie
}

// flaky to magazyn sesji, który zawodzi na żądanie.
type flaky struct {
	store.Sessions
	f *fixture
}

func (s flaky) Session(ctx context.Context, h store.TokenHash) (store.Session, error) {
	if s.f.down {
		return store.Session{}, store.Fail(store.CodeFailure, "the database operation failed", errors.New("connection refused"))
	}
	return s.Sessions.Session(ctx, h)
}

// setup buduje małą aplikację: strona publiczna, strona i operacja dla zalogowanych.
func setup(t testing.TB, c Config) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)}
	mem := memstore.New()
	if err := mem.CreateAccount(ctx, store.Account{ID: "account-1", Login: "user@example.org", State: store.StateActive, CreatedAt: f.now}); err != nil {
		t.Fatal(err)
	}
	var err error
	f.sessions, err = session.New(session.Config{Store: flaky{mem, f}, Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	c.Sessions = f.sessions
	auth, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	page := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.reached = append(f.reached, name)
			who := "anonymous"
			if s := Session(r); s != nil {
				who = s.AccountID
			}
			io.WriteString(w, name+" "+who)
		})
	}
	mux.Handle("GET /{$}", page("home"))
	mux.Handle("POST /login", page("login"))
	mux.Handle("GET /documents", auth.Require(page("documents")))
	mux.Handle("POST /documents", auth.Require(page("create")))
	f.app = auth.Handler(mux)
	return f
}

// signIn zaczyna sesję i zwraca jej ciasteczko oraz token CSRF.
func (f *fixture) signIn() (*http.Cookie, string) {
	f.t.Helper()
	w := httptest.NewRecorder()
	s, err := f.sessions.Start(ctx, w, httptest.NewRequest("POST", "https://app.example.org/login", nil), session.Start{AccountID: "account-1", Method: "password"})
	if err != nil {
		f.t.Fatal(err)
	}
	return w.Result().Cookies()[0], s.CSRFToken
}

func (f *fixture) do(method, path, body string, cookie *http.Cookie, headers ...string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "https://app.example.org"+path, rd)
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	if cookie != nil {
		r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	f.reached = nil
	w := httptest.NewRecorder()
	f.app.ServeHTTP(w, r)
	return w
}

func (f *fixture) expect(what string, w *httptest.ResponseRecorder, status int, body string) {
	f.t.Helper()
	if w.Code != status || strings.TrimSpace(w.Body.String()) != body {
		f.t.Errorf("%s: %d %q, want %d %q", what, w.Code, strings.TrimSpace(w.Body.String()), status, body)
	}
}

// Żądanie z innej witryny i żądanie w sesji bez jej tokenu dostają 403 i nie docierają do handlera; to samo
// żądanie z tej samej witryny z tokenem przechodzi (K3: CSRF).
// REQ: CSRF-001 CSRF-003
func TestForgedRequests(t *testing.T) {
	f := setup(t, Config{})
	cookie, token := f.signIn()

	f.expect("a cross-site POST with the victim's cookie", f.do("POST", "/documents", "title=x", cookie, "Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example.net"),
		403, "Forbidden [csrf-cross-origin]")
	f.expect("a cross-site POST that guessed a token", f.do("POST", "/documents", "csrf_token="+strings.Repeat("A", 43), cookie, "Origin", "https://evil.example.net"),
		403, "Forbidden [csrf-cross-origin]")
	f.expect("a POST within the session without the token", f.do("POST", "/documents", "title=x", cookie, "Sec-Fetch-Site", "same-origin"),
		403, "Forbidden [csrf-token-missing]")
	f.expect("a POST with a wrong token", f.do("POST", "/documents", "csrf_token="+strings.Repeat("A", 43), cookie),
		403, "Forbidden [csrf-token-mismatch]")
	f.expect("a cross-site POST to the sign-in form", f.do("POST", "/login", "login=x", nil, "Sec-Fetch-Site", "cross-site"),
		403, "Forbidden [csrf-cross-origin]")
	if len(f.reached) != 0 {
		t.Errorf("a refused request reached %v", f.reached)
	}
	f.expect("a same-origin POST with the token", f.do("POST", "/documents", "title=x&csrf_token="+token, cookie, "Sec-Fetch-Site", "same-origin", "Origin", "https://app.example.org"),
		200, "create account-1")
	f.expect("a same-origin POST to the sign-in form without a session", f.do("POST", "/login", "login=x", nil, "Sec-Fetch-Site", "same-origin"),
		200, "login anonymous")
	f.expect("a cross-site GET of a public page", f.do("GET", "/", "", nil, "Sec-Fetch-Site", "cross-site"), 200, "home anonymous")

	// token wyłączony w konfiguracji: zostaje kontrola pochodzenia
	off, err := csrf.New(csrf.Config{NoToken: true})
	if err != nil {
		t.Fatal(err)
	}
	g := setup(t, Config{CSRF: off})
	cookie, _ = g.signIn()
	g.expect("NoToken, same-origin POST", g.do("POST", "/documents", "title=x", cookie, "Sec-Fetch-Site", "same-origin"), 200, "create account-1")
	g.expect("NoToken, cross-site POST", g.do("POST", "/documents", "title=x", cookie, "Sec-Fetch-Site", "cross-site"), 403, "Forbidden [csrf-cross-origin]")
}

// Żądanie HTMX z tej samej witryny przechodzi z tokenem w nagłówku; bez sesji (także po jej wygaśnięciu) żądanie
// HTMX dostaje HX-Redirect, a zwykłe żądanie przekierowanie.
// REQ: CSRF-004
func TestHTMX(t *testing.T) {
	f := setup(t, Config{})
	cookie, token := f.signIn()
	htmx := []string{"HX-Request", "true", "Sec-Fetch-Site", "same-origin", "Origin", "https://app.example.org"}

	f.expect("an HTMX POST with the token in the header", f.do("POST", "/documents", "title=x", cookie, append(htmx, "X-CSRF-Token", token)...),
		200, "create account-1")
	f.expect("an HTMX GET", f.do("GET", "/documents", "", cookie, htmx...), 200, "documents account-1")
	f.expect("an HTMX POST without the token", f.do("POST", "/documents", "title=x", cookie, htmx...), 403, "Forbidden [csrf-token-missing]")

	// sesja wygasa
	f.now = f.now.Add(session.DefaultIdleTimeout)
	w := f.do("POST", "/documents", "title=x", cookie, append(htmx, "X-CSRF-Token", token)...)
	f.expect("an HTMX POST after the session expired", w, 401, "Unauthorized [httpauth-sign-in-required]")
	if w.Header().Get("HX-Redirect") != "/login" || w.Header().Get("Location") != "" || len(f.reached) != 0 {
		t.Errorf("headers %v, reached %v", w.Header(), f.reached)
	}
	w = f.do("GET", "/documents", "", cookie, htmx...)
	if w.Code != 401 || w.Header().Get("HX-Redirect") != "/login" {
		t.Errorf("an HTMX GET after expiry: %d %v", w.Code, w.Header())
	}
	w = f.do("GET", "/documents", "", cookie)
	if w.Code != 303 || w.Header().Get("Location") != "/login" || w.Header().Get("HX-Redirect") != "" || len(f.reached) != 0 {
		t.Errorf("a plain GET after expiry: %d %v", w.Code, w.Header())
	}
	w = f.do("POST", "/documents", "title=x", cookie)
	f.expect("a plain POST after expiry", w, 401, "Unauthorized [httpauth-sign-in-required]")
	if w.Header().Get("HX-Redirect") != "" {
		t.Error("a plain POST got HX-Redirect")
	}
	// nagłówek HX-Request o innej wartości nie jest żądaniem HTMX
	if w = f.do("GET", "/documents", "", nil, "HX-Request", "false"); w.Code != 303 {
		t.Errorf("HX-Request: false: %d", w.Code)
	}
	// własny adres logowania
	g := setup(t, Config{LoginURL: "/auth/sign-in"})
	if w = g.do("GET", "/documents", "", nil); w.Header().Get("Location") != "/auth/sign-in" {
		t.Errorf("custom sign-in URL: %v", w.Header())
	}
	if w = g.do("GET", "/documents", "", nil, "HX-Request", "true"); w.Header().Get("HX-Redirect") != "/auth/sign-in" {
		t.Errorf("custom sign-in URL for HTMX: %v", w.Header())
	}
}

// Strona dla zalogowanych nie jest dostępna bez ważnej sesji; handler dostaje sesję z kontekstu; odpowiedzi dla
// zalogowanych nie trafiają do pamięci podręcznej.
func TestRequire(t *testing.T) {
	f := setup(t, Config{})
	if w := f.do("GET", "/documents", "", nil); w.Code != 303 || len(f.reached) != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("anonymous GET: %d, reached %v, %v", w.Code, f.reached, w.Header())
	}
	forged := &http.Cookie{Name: session.DefaultCookieName, Value: strings.Repeat("A", 43)}
	if w := f.do("GET", "/documents", "", forged); w.Code != 303 || len(f.reached) != 0 {
		t.Errorf("a made-up cookie: %d, reached %v", w.Code, f.reached)
	}
	cookie, _ := f.signIn()
	w := f.do("GET", "/documents", "", cookie)
	f.expect("signed in", w, 200, "documents account-1")
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control of a page for a signed-in user: %q", w.Header().Get("Cache-Control"))
	}
	f.expect("a public page, signed in", f.do("GET", "/", "", cookie), 200, "home account-1")
	w = f.do("GET", "/", "", nil)
	f.expect("a public page, anonymous", w, 200, "home anonymous")
	if w.Header().Get("Cache-Control") != "" {
		t.Error("a public page for an anonymous visitor is marked no-store")
	}
	// po wylogowaniu to samo ciasteczko nie daje dostępu
	if err := f.sessions.End(ctx, httptest.NewRecorder(), func() *http.Request {
		r := httptest.NewRequest("POST", "https://app.example.org/logout", nil)
		r.AddCookie(cookie)
		return r
	}()); err != nil {
		t.Fatal(err)
	}
	if w := f.do("GET", "/documents", "", cookie); w.Code != 303 || len(f.reached) != 0 {
		t.Errorf("after sign-out: %d, reached %v", w.Code, f.reached)
	}
	// poza pośrednikiem Session zwraca nil
	if Session(httptest.NewRequest("GET", "/", nil)) != nil {
		t.Error("Session outside the middleware")
	}
}

// Awaria magazynu sesji: 503 ze stałym kodem, żądanie nie dociera do handlera ani jako zalogowane, ani jako
// anonimowe.
// REQ: STO-004
func TestStoreFailure(t *testing.T) {
	f := setup(t, Config{})
	cookie, _ := f.signIn()
	f.down = true
	for _, path := range []string{"/documents", "/"} {
		w := f.do("GET", path, "", cookie)
		f.expect("store down, "+path, w, 503, "Service Unavailable [httpauth-unavailable]")
		if len(f.reached) != 0 {
			t.Errorf("%s reached %v", path, f.reached)
		}
	}
	// żądanie bez ciasteczka nie pyta magazynu i działa
	f.expect("store down, anonymous", f.do("GET", "/", "", nil), 200, "home anonymous")
}

func TestConfig(t *testing.T) {
	f := setup(t, Config{})
	for name, c := range map[string]Config{
		"no session manager":            {},
		"a sign-in URL on another site": {Sessions: f.sessions, LoginURL: "https://evil.example.net/login"},
		"a protocol-relative URL":       {Sessions: f.sessions, LoginURL: "//evil.example.net/login"},
		"a backslash URL":               {Sessions: f.sessions, LoginURL: `/\evil.example.net`},
		"a relative URL":                {Sessions: f.sessions, LoginURL: "login"},
		"a URL with a line break":       {Sessions: f.sessions, LoginURL: "/login\r\nX: y"},
	} {
		_, err := New(c)
		var e *Error
		if !errors.As(err, &e) || e.Code != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	// własna strona błędu dostaje status i kod
	var got []string
	g := setup(t, Config{Error: func(w http.ResponseWriter, r *http.Request, status int, code string) {
		got = append(got, fmt.Sprint(status, " ", code))
		w.WriteHeader(status)
	}})
	cookie, _ := g.signIn()
	g.do("POST", "/documents", "title=x", cookie)
	g.do("POST", "/documents", "title=x", nil)
	g.down = true
	g.do("GET", "/", "", cookie)
	want := []string{"403 " + string(csrf.CodeTokenMissing), "401 " + string(CodeSignInRequired), "503 " + string(CodeUnavailable)}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the error hook got %v", got)
	}
}

func Example() {
	accounts := memstore.New() // sqlstore.New(db) in production
	accounts.CreateAccount(ctx, store.Account{ID: "7d3f9c", Login: "jan.kowalski@example.org", State: store.StateActive, CreatedAt: time.Now()})
	sessions, _ := session.New(session.Config{Store: accounts})
	auth, err := New(Config{Sessions: sessions})
	if err != nil {
		fmt.Println(err)
		return
	}

	mux := http.NewServeMux()
	mux.Handle("GET /documents", auth.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "documents of %s", Session(r).AccountID)
	})))
	app := auth.Handler(mux) // every request goes through Handler

	// A visitor who is not signed in is sent to the sign-in page.
	w := httptest.NewRecorder()
	app.ServeHTTP(w, httptest.NewRequest("GET", "https://app.example.org/documents", nil))
	fmt.Println(w.Code, w.Header().Get("Location"))

	// After sign-in the same request reaches the handler.
	login := httptest.NewRecorder()
	sessions.Start(ctx, login, httptest.NewRequest("POST", "https://app.example.org/login", nil), session.Start{AccountID: "7d3f9c", Method: "password"})
	r := httptest.NewRequest("GET", "https://app.example.org/documents", nil)
	r.AddCookie(login.Result().Cookies()[0])
	w = httptest.NewRecorder()
	app.ServeHTTP(w, r)
	fmt.Println(w.Code, w.Body.String())
	// Output:
	// 303 /login
	// 200 documents of 7d3f9c
}
