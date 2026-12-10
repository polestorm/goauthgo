package main

import (
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/flow"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/totp"
)

const testPassword = "kq zielony tramwaj 2026"

// browser to minimalna przeglądarka testów: pamięta ciasteczka i wysyła nagłówki żądania z tej samej witryny.
type browser struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]string
}

func newBrowser(t *testing.T, htmx []byte) *browser {
	t.Helper()
	h, err := newApp(config{htmx: htmx, password: testPassword, params: password.Params{Memory: 64, Time: 1, Parallelism: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return &browser{t: t, h: h, cookies: map[string]string{}}
}

func (b *browser) do(method, path string, form url.Values, headers ...string) (*http.Response, string) {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, "https://demo.example"+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	for name, value := range b.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	resp := rec.Result()
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	text, _ := io.ReadAll(resp.Body)
	return resp, string(text)
}

var tokenField = regexp.MustCompile(`name="csrf_token" value="([A-Za-z0-9_-]{43})"`)

// Strony publiczne odpowiadają, strony kolejnych etapów wymagają logowania, a każda odpowiedź ma nagłówki
// bezpieczeństwa.
func TestPages(t *testing.T) {
	b := newBrowser(t, nil)
	for _, c := range []struct {
		method, path string
		status       int
		body         string
	}{
		{"GET", "/", http.StatusOK, "Not signed in"},
		{"GET", "/healthz", http.StatusOK, "ok"},
		{"GET", "/login", http.StatusOK, "Sign in"},
		{"GET", "/account", http.StatusSeeOther, ""},
		{"POST", "/sign", http.StatusUnauthorized, "httpauth-sign-in-required"},
		{"GET", "/static/htmx.min.js", http.StatusNotFound, "not fetched"},
		{"GET", "/missing", http.StatusNotFound, ""},
	} {
		resp, body := b.do(c.method, c.path, nil)
		if resp.StatusCode != c.status || !strings.Contains(body, c.body) {
			t.Errorf("%s %s: status %d, body %q; want %d with %q", c.method, c.path, resp.StatusCode, body, c.status, c.body)
		}
		for _, name := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Cache-Control"} {
			if resp.Header.Get(name) == "" {
				t.Errorf("%s %s: no %s header", c.method, c.path, name)
			}
		}
	}
}

// Cały przebieg: nieudane i udane logowanie, strona konta, żądanie HTMX z tokenem, żądania sfałszowane,
// wylogowanie i brak dostępu po nim (K8, na razie bez przeglądarki).
func TestSignInFlow(t *testing.T) {
	b := newBrowser(t, []byte("/* htmx */"))

	// złe hasło i nieznany adres dają tę samą odpowiedź i nie dają ciasteczka
	_, wrong := b.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {"wrong password 2026"}})
	respUnknown, unknown := b.do("POST", "/login", url.Values{"login": {"nobody@example.org"}, "password": {testPassword}})
	if respUnknown.StatusCode != http.StatusUnauthorized || wrong != unknown || !strings.Contains(wrong, "is not right") || len(b.cookies) != 0 {
		t.Fatalf("failed sign-in: %d, same page %v, cookies %v", respUnknown.StatusCode, wrong == unknown, b.cookies)
	}
	if strings.Contains(wrong, "wrong password 2026") || strings.Contains(unknown, testPassword) {
		t.Error("the page repeats the password")
	}

	resp, _ := b.do("POST", "/login", url.Values{"login": {" Demo@Example.org "}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/account" || b.cookies["__Host-session"] == "" {
		t.Fatalf("sign-in: %d %v, cookies %v", resp.StatusCode, resp.Header, b.cookies)
	}
	resp, page := b.do("GET", "/account", nil)
	m := tokenField.FindStringSubmatch(page)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, demoLogin) || m == nil {
		t.Fatalf("account page: %d %q", resp.StatusCode, page)
	}
	token := m[1]
	if !strings.Contains(page, `hx-headers:inherited='{"X-CSRF-Token": "`+token+`"}'`) || !strings.Contains(page, `src="/static/htmx.min.js"`) {
		t.Errorf("the account page does not give the token to HTMX: %q", page)
	}
	if strings.Contains(page, b.cookies["__Host-session"]) {
		t.Error("the page holds the session token")
	}
	if resp, js := b.do("GET", "/static/htmx.min.js", nil); resp.StatusCode != http.StatusOK || js != "/* htmx */" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/javascript") {
		t.Errorf("htmx.min.js: %d %q", resp.StatusCode, js)
	}
	if resp, _ := b.do("GET", "/login", nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("the sign-in page for a signed-in user: %d", resp.StatusCode)
	}

	// HTMX: z tokenem w nagłówku przechodzi, bez tokenu i z innej witryny nie
	if resp, frag := b.do("POST", "/account/ping", nil, "HX-Request", "true", "X-CSRF-Token", token); resp.StatusCode != http.StatusOK || !strings.HasPrefix(frag, "answer 1 at ") {
		t.Errorf("HTMX request: %d %q", resp.StatusCode, frag)
	}
	if resp, body := b.do("POST", "/account/ping", nil, "HX-Request", "true"); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "csrf-token-missing") {
		t.Errorf("HTMX request without the token: %d %q", resp.StatusCode, body)
	}
	if resp, body := b.do("POST", "/account/ping", nil, "X-CSRF-Token", token, "Sec-Fetch-Site", "cross-site", "Origin", "https://attacker.example"); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "csrf-cross-origin") {
		t.Errorf("cross-site request: %d %q", resp.StatusCode, body)
	}
	if resp, _ := b.do("POST", "/logout", nil, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden || b.cookies["__Host-session"] == "" {
		t.Errorf("cross-site sign-out: %d", resp.StatusCode)
	}
	if resp, body := b.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {testPassword}}, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site sign-in: %d %q", resp.StatusCode, body)
	}

	// wylogowanie; skopiowane ciasteczko nie działa
	stolen := b.cookies["__Host-session"]
	resp, _ = b.do("POST", "/logout", url.Values{"csrf_token": {token}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" || len(b.cookies) != 0 {
		t.Fatalf("sign-out: %d, cookies %v", resp.StatusCode, b.cookies)
	}
	b.cookies["__Host-session"] = stolen
	if resp, _ := b.do("GET", "/account", nil); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("the account page after sign-out: %d", resp.StatusCode)
	}
	if resp, _ := b.do("POST", "/account/ping", nil, "HX-Request", "true", "X-CSRF-Token", token); resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("HX-Redirect") != "/login" {
		t.Errorf("an HTMX request after sign-out: %d %v", resp.StatusCode, resp.Header)
	}
}

// Po czterech nieudanych próbach strona logowania każe czekać (429 z Retry-After), także przy poprawnym haśle.
func TestThrottledSignIn(t *testing.T) {
	b := newBrowser(t, nil)
	for i := 0; i < 4; i++ {
		if resp, _ := b.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {"wrong password 2026"}}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, resp.StatusCode)
		}
	}
	resp, page := b.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {testPassword}})
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || !strings.Contains(page, "Too many failed attempts") || len(b.cookies) != 0 {
		t.Errorf("the fifth attempt: %d, Retry-After %q, cookies %v", resp.StatusCode, resp.Header.Get("Retry-After"), b.cookies)
	}
}

var (
	otpauthText = regexp.MustCompile(`<code id="otpauth">([^<]+)</code>`)
	backupText  = regexp.MustCompile(`<li><code>([A-Z2-7-]{29})</code></li>`)
)

// Drugi składnik w aplikacji: zapis generatora, potwierdzenie kodem, kody zapasowe, logowanie z kodem i bez,
// wyłączenie.
func TestSecondFactorFlow(t *testing.T) {
	b := newBrowser(t, nil)
	signIn := func(code string) (*http.Response, string) {
		return b.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {testPassword}, "code": {code}})
	}
	token := func() string {
		_, page := b.do("GET", "/account", nil)
		m := tokenField.FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no CSRF token on the account page: %q", page)
		}
		return m[1]
	}
	if resp, _ := signIn(""); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	resp, page := b.do("POST", "/account/totp/enroll", url.Values{"csrf_token": {token()}})
	m := otpauthText.FindStringSubmatch(page)
	if resp.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("enroll: %d %q", resp.StatusCode, page)
	}
	key, err := totp.ParseURI(html.UnescapeString(m[1]))
	if err != nil || key.Account != demoLogin {
		t.Fatalf("the address on the page: %q, %v", m[1], err)
	}
	if resp, page := b.do("POST", "/account/totp/confirm", url.Values{"csrf_token": {token()}, "code": {"000000"}}); resp.StatusCode != http.StatusConflict || !strings.Contains(page, "not right") {
		t.Errorf("confirmation with a wrong code: %d", resp.StatusCode)
	}
	resp, page = b.do("POST", "/account/totp/confirm", url.Values{"csrf_token": {token()}, "code": {totp.At(key.Secret, time.Now(), totp.Params{})}})
	codes := backupText.FindAllStringSubmatch(page, -1)
	if resp.StatusCode != http.StatusOK || len(codes) != 10 {
		t.Fatalf("confirmation: %d, %d backup codes, %q", resp.StatusCode, len(codes), page)
	}
	if _, page := b.do("GET", "/account", nil); !strings.Contains(page, "Second factor: on, 10 backup codes left") || !strings.Contains(html.UnescapeString(page), "password+totp") {
		t.Errorf("the account page after confirmation: %q", page)
	}
	b.do("POST", "/logout", url.Values{"csrf_token": {token()}})

	// logowanie: bez kodu pytanie o kod, ze złym odmowa, z kodem zapasowym wejście
	if resp, page := signIn(""); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(page, "second factor") || len(b.cookies) != 0 {
		t.Errorf("sign-in without a code: %d", resp.StatusCode)
	}
	if resp, page := signIn("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(page, "code is not right") {
		t.Errorf("sign-in with a wrong backup code: %d", resp.StatusCode)
	}
	if resp, _ := signIn(codes[0][1]); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in with a backup code: %d", resp.StatusCode)
	}
	if _, page := b.do("GET", "/account", nil); !strings.Contains(page, "9 backup codes left") || !strings.Contains(html.UnescapeString(page), "password+backup") {
		t.Errorf("the account page after a backup code: %q", page)
	}
	if resp, _ := b.do("POST", "/account/totp/disable", url.Values{"csrf_token": {token()}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("disable: %d", resp.StatusCode)
	}
	if _, page := b.do("GET", "/account", nil); !strings.Contains(page, "Second factor: off") {
		t.Errorf("the account page after disabling: %q", page)
	}
	// operacje na składniku bez tokenu CSRF są odrzucane
	if resp, _ := b.do("POST", "/account/totp/enroll", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("enroll without the CSRF token: %d", resp.StatusCode)
	}
}

// Ponowne uwierzytelnienie i potwierdzenie przed podpisem: złe hasło to odmowa, dobre odnawia sesję (nowe
// ciasteczko) albo daje potwierdzenie; pięć złych prób z rzędu kończy sesję.
func TestReauthFlow(t *testing.T) {
	b := newBrowser(t, nil)
	token := func() string {
		_, page := b.do("GET", "/account", nil)
		m := tokenField.FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("no CSRF token on the account page: %q", page)
		}
		return m[1]
	}
	form := func(pw string) url.Values { return url.Values{"csrf_token": {token()}, "password": {pw}} }
	if resp, _ := b.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {testPassword}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	if resp, page := b.do("POST", "/sign", form("not the password at all")); resp.StatusCode != http.StatusConflict || !strings.Contains(page, "password is not right") {
		t.Errorf("signing with a wrong password: %d", resp.StatusCode)
	}
	if resp, page := b.do("POST", "/sign", form(testPassword)); resp.StatusCode != http.StatusOK || !strings.Contains(page, "demo-account") || !strings.Contains(page, "confirmed with: password") {
		t.Errorf("signing: %d %q", resp.StatusCode, page)
	}
	if resp, _ := b.do("POST", "/sign", url.Values{"password": {testPassword}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("signing without the CSRF token: %d", resp.StatusCode)
	}
	before := b.cookies["__Host-session"]
	if resp, _ := b.do("POST", "/account/reauth", form(testPassword)); resp.StatusCode != http.StatusSeeOther || b.cookies["__Host-session"] == before {
		t.Errorf("re-authentication: %d, cookie replaced: %v", resp.StatusCode, b.cookies["__Host-session"] != before)
	}
	for i := 0; i < 4; i++ {
		if resp, _ := b.do("POST", "/account/reauth", form("not the password at all")); resp.StatusCode != http.StatusConflict {
			t.Fatalf("failure %d: %d", i+1, resp.StatusCode)
		}
	}
	// piąta próba od razu jest opóźniona, więc sesja jeszcze trwa
	if resp, page := b.do("POST", "/account/reauth", form("not the password at all")); resp.StatusCode != http.StatusConflict || !strings.Contains(page, "Wait a moment") {
		t.Errorf("the fifth attempt at once: %d", resp.StatusCode)
	}
}

// csrfOf czyta token CSRF ze strony konta.
func csrfOf(t *testing.T, b *browser) string {
	t.Helper()
	_, page := b.do("GET", "/account", nil)
	m := tokenField.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no CSRF token on the account page: %q", page)
	}
	return m[1]
}

func signIn(t *testing.T, b *browser, pw string) {
	t.Helper()
	if resp, _ := b.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {pw}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
}

// Zmiana hasła na stronie konta: złe bieżące hasło i hasło za krótkie są odrzucone słowami dla użytkownika,
// nowe hasło działa przy następnym logowaniu, stare nie.
func TestPasswordChange(t *testing.T) {
	b := newBrowser(t, nil)
	signIn(t, b, testPassword)
	const next = "zupelnie nowe haslo 2026 demo"
	change := func(current, pw string) (*http.Response, string) {
		return b.do("POST", "/account/password", url.Values{"csrf_token": {csrfOf(t, b)}, "current": {current}, "next": {pw}})
	}
	if resp, page := change("not the password at all", next); resp.StatusCode != http.StatusConflict || !strings.Contains(page, "password is not right") {
		t.Errorf("a wrong current password: %d", resp.StatusCode)
	}
	if resp, page := change(testPassword, "short"); resp.StatusCode != http.StatusConflict || !strings.Contains(page, "not accepted") {
		t.Errorf("a short new password: %d %q", resp.StatusCode, page)
	}
	if resp, page := change(testPassword, next); resp.StatusCode != http.StatusOK || !strings.Contains(page, "The password is changed") {
		t.Fatalf("the change: %d", resp.StatusCode)
	}
	fresh := newBrowser(t, nil)
	fresh.h = b.h
	if resp, _ := fresh.do("POST", "/login", url.Values{"login": {demoLogin}, "password": {testPassword}}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("the old password: %d", resp.StatusCode)
	}
	signIn(t, fresh, next)
}

// Reset hasła: ta sama odpowiedź dla adresu z kontem i bez, odnośnik działa raz, sesje konta kończą się.
func TestPasswordReset(t *testing.T) {
	var sent []flow.ResetMessage
	h, err := newApp(config{password: testPassword, params: password.Params{Memory: 64, Time: 1, Parallelism: 1},
		sendReset: func(m flow.ResetMessage) { sent = append(sent, m) }})
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{t: t, h: h, cookies: map[string]string{}}
	signIn(t, b, testPassword)
	visitor := &browser{t: t, h: h, cookies: map[string]string{}}
	if resp, page := visitor.do("GET", "/reset", nil); resp.StatusCode != http.StatusOK || !strings.Contains(page, "Send the link") {
		t.Fatalf("the reset page: %d", resp.StatusCode)
	}
	_, known := visitor.do("POST", "/reset/request", url.Values{"login": {demoLogin}})
	_, unknown := visitor.do("POST", "/reset/request", url.Values{"login": {"nobody@example.org"}})
	if known != unknown || !strings.Contains(known, "on its way") || len(sent) != 1 {
		t.Fatalf("the answers differ or %d messages were sent", len(sent))
	}
	token := sent[0].Token
	if resp, page := visitor.do("GET", "/reset/new?token="+url.QueryEscape(token), nil); resp.StatusCode != http.StatusOK || !strings.Contains(page, `name="token" value="`+token+`"`) {
		t.Fatalf("the page of the link: %d", resp.StatusCode)
	}
	const next = "haslo po resecie w demo 2026"
	if resp, page := visitor.do("POST", "/reset", url.Values{"token": {token}, "next": {"short"}}); resp.StatusCode != http.StatusConflict || !strings.Contains(page, "not accepted") {
		t.Errorf("a short password: %d %q", resp.StatusCode, page)
	}
	if resp, page := visitor.do("POST", "/reset", url.Values{"token": {token}, "next": {next}}); resp.StatusCode != http.StatusOK || !strings.Contains(page, "The password is changed") {
		t.Fatalf("the reset: %d %q", resp.StatusCode, page)
	}
	if resp, page := visitor.do("POST", "/reset", url.Values{"token": {token}, "next": {next + " again"}}); resp.StatusCode != http.StatusConflict || !strings.Contains(page, "does not work any more") {
		t.Errorf("the link used twice: %d", resp.StatusCode)
	}
	if resp, _ := b.do("GET", "/account", nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a session from before the reset: %d", resp.StatusCode)
	}
	signIn(t, visitor, next)
}

// Lista sesji na stronie konta i zakończenie cudzej sesji tego samego konta.
func TestSessionsPage(t *testing.T) {
	b := newBrowser(t, nil)
	signIn(t, b, testPassword)
	other := &browser{t: t, h: b.h, cookies: map[string]string{}}
	signIn(t, other, testPassword)
	_, page := b.do("GET", "/account", nil)
	ids := regexp.MustCompile(`name="id" value="([0-9a-f]{16})"`).FindAllStringSubmatch(page, -1)
	if len(ids) != 1 || strings.Count(page, "signed in at") != 2 || !strings.Contains(page, "(this session)") {
		t.Fatalf("the list of sessions: %d ids in %q", len(ids), page)
	}
	if resp, _ := b.do("POST", "/account/sessions/end", url.Values{"csrf_token": {csrfOf(t, b)}, "id": {ids[0][1]}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ending a session: %d", resp.StatusCode)
	}
	if resp, _ := other.do("GET", "/account", nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("the ended session still works: %d", resp.StatusCode)
	}
	if resp, _ := b.do("GET", "/account", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("the own session: %d", resp.StatusCode)
	}
	signIn(t, other, testPassword)
	if resp, _ := b.do("POST", "/account/sessions/end-others", url.Values{"csrf_token": {csrfOf(t, b)}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ending the other sessions: %d", resp.StatusCode)
	}
	if resp, _ := other.do("GET", "/account", nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("another session survived: %d", resp.StatusCode)
	}
}
