// Pakiet attack zawiera katalog ataków kryterium K3 (ADR 0001): każdy scenariusz atakuje przez HTTP małą
// aplikację złożoną z pakietów biblioteki tak, jak składa je cmd/demo, z zegarem pod kontrolą testu.
package attack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/flow"
	"github.com/polestorm/goauthgo/httpauth"
	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
	"github.com/polestorm/goauthgo/totp"
)

const (
	origin      = "https://app.example.org"
	victim      = "victim@example.org"
	victimPass  = "kq zielony tramwaj 2026 dluzszy"
	attackerIP  = "203.0.113.66"
	victimIP    = "192.0.2.7"
	cookieName  = session.DefaultCookieName
	otherVictim = "second@example.org"
)

var ctx = context.Background()

// site to atakowana aplikacja.
type site struct {
	t        *testing.T
	mem      *memstore.Store
	now      time.Time
	flow     *flow.Flow
	sessions *session.Manager
	handler  http.Handler
	hashed   atomic.Int64 // ile haseł dotarło do hashera
	notes    atomic.Int64 // ile razy wykonała się operacja zmieniająca stan
	sent     []flow.ResetMessage
}

func newSite(t *testing.T, hc password.Config) *site {
	t.Helper()
	s := &site{t: t, mem: memstore.New(), now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return s.now }
	if hc.Params == (password.Params{}) {
		hc.Params = password.Params{Memory: 64, Time: 1, Parallelism: 1}
	}
	hc.Normalize = func(pw string) string { s.hashed.Add(1); return pw }
	hasher, err := password.NewHasher(hc)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := password.Hash(victimPass, hc.Params)
	for i, login := range []string{victim, otherVictim, "locked@example.org", "closed@example.org"} {
		state := []store.AccountState{store.StateActive, store.StateActive, store.StateLocked, store.StateDisabled}[i]
		a := store.Account{ID: fmt.Sprintf("account-%d", i+1), Login: login, PasswordHash: hash, State: state, CreatedAt: s.now, PasswordChangedAt: s.now}
		if err := s.mem.CreateAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	limiter, err := throttle.New(throttle.Config{Store: s.mem, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if s.sessions, err = session.New(session.Config{Store: s.mem, Now: clock}); err != nil {
		t.Fatal(err)
	}
	if s.flow, err = flow.New(ctx, flow.Config{
		Accounts: s.mem, Hasher: hasher, Limiter: limiter, Sessions: s.sessions, Now: clock, Factors: s.mem, Resets: s.mem,
		Issuer:    "attack test",
		SendReset: func(_ context.Context, m flow.ResetMessage) error { s.sent = append(s.sent, m); return nil },
	}); err != nil {
		t.Fatal(err)
	}
	s.hashed.Store(0)
	auth, err := httpauth.New(httpauth.Config{Sessions: s.sessions})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		_, err := s.flow.Login(r.Context(), w, r, flow.Credentials{Login: r.PostFormValue("login"), Password: r.PostFormValue("password"), Code: r.PostFormValue("code")})
		s.answer(w, err)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		// błąd integratora, przed którym biblioteka ma chronić: logowanie pod metodą bezpieczną
		_, err := s.flow.Login(r.Context(), w, r, flow.Credentials{Login: r.URL.Query().Get("login"), Password: r.URL.Query().Get("password")})
		s.answer(w, err)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) { s.answer(w, s.flow.Logout(r.Context(), w, r)) })
	mux.HandleFunc("POST /reset/request", func(w http.ResponseWriter, r *http.Request) {
		s.answer(w, s.flow.RequestReset(r.Context(), r, r.PostFormValue("login")))
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, r *http.Request) {
		s.answer(w, s.flow.ResetPassword(r.Context(), r, r.PostFormValue("token"), r.PostFormValue("password"), r.PostFormValue("code")))
	})
	mux.Handle("GET /account", auth.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := httpauth.Session(r)
		fmt.Fprintf(w, "account %s token %s", cur.AccountID, cur.CSRFToken)
	})))
	mux.Handle("POST /account/note", auth.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.notes.Add(1)
		w.Write([]byte("noted"))
	})))
	mux.Handle("GET /account/note", auth.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("form")) })))
	s.handler = auth.Handler(mux)
	return s
}

// answer zamienia wynik operacji na odpowiedź tak, jak robi to aplikacja: stały tekst dla każdego kodu.
func (s *site) answer(w http.ResponseWriter, err error) {
	var fe *flow.Error
	switch {
	case err == nil:
		w.Write([]byte("ok"))
	case !errors.As(err, &fe):
		http.Error(w, "error", http.StatusInternalServerError)
	case fe.Code == flow.CodeWait:
		w.Header().Set("Retry-After", strconv.Itoa(int(fe.RetryAfter/time.Second)+1))
		http.Error(w, "wait", http.StatusTooManyRequests)
	case fe.Code == flow.CodeBusy || fe.Code == flow.CodeUnavailable:
		http.Error(w, "busy", http.StatusServiceUnavailable)
	case fe.Code == flow.CodeMethod:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	case fe.Code == flow.CodeSecondFactor || fe.Code == flow.CodeCodeFailed:
		http.Error(w, "code", http.StatusUnauthorized)
	default:
		http.Error(w, "refused", http.StatusUnauthorized)
	}
}

// client to przeglądarka albo skrypt napastnika: adres, ciasteczka i nagłówki pod pełną kontrolą testu.
type client struct {
	s       *site
	ip      string
	cookies map[string]string
}

func (s *site) client(ip string) *client { return &client{s: s, ip: ip, cookies: map[string]string{}} }

// do wysyła żądanie; headers to pary nazwa, wartość. Bez nagłówka Sec-Fetch-Site żądanie udaje to samo źródło.
func (c *client) do(method, path string, form url.Values, headers ...string) (int, string, http.Header) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, origin+path, body)
	r.RemoteAddr = c.ip + ":40000"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			r.Header.Del(headers[i])
		} else {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	for name, value := range c.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	w := httptest.NewRecorder()
	c.s.handler.ServeHTTP(w, r)
	resp := w.Result()
	for _, k := range resp.Cookies() {
		if k.MaxAge < 0 || k.Value == "" {
			delete(c.cookies, k.Name)
		} else {
			c.cookies[k.Name] = k.Value
		}
	}
	text, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(text), resp.Header
}

func (c *client) login(login, pw, code string) int {
	status, _, _ := c.do("POST", "/login", url.Values{"login": {login}, "password": {pw}, "code": {code}})
	return status
}

// csrf czyta token CSRF ze strony konta.
func (c *client) csrf() string {
	_, page, _ := c.do("GET", "/account", nil)
	_, token, _ := strings.Cut(page, " token ")
	return token
}

// enableTOTP włącza ofierze drugi składnik i zwraca sekret generatora.
func (s *site) enableTOTP(c *client) []byte {
	s.t.Helper()
	r := httptest.NewRequest("POST", origin+"/account/totp", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: c.cookies[cookieName]})
	cur, err := s.sessions.Load(ctx, r)
	if err != nil {
		s.t.Fatal(err)
	}
	e, err := s.flow.EnrollTOTP(ctx, cur)
	if err != nil {
		s.t.Fatal(err)
	}
	key, _ := totp.ParseURI(e.URI)
	w := httptest.NewRecorder()
	if _, err := s.flow.ConfirmTOTP(ctx, w, r, cur, totp.At(key.Secret, s.now, totp.Params{})); err != nil {
		s.t.Fatal(err)
	}
	c.cookies[cookieName] = w.Result().Cookies()[0].Value
	s.now = s.now.Add(time.Minute)
	return key.Secret
}

// TestAttackCatalog to katalog ataków kryterium K3. Każdy scenariusz mówi, co robi napastnik i co musi go
// zatrzymać; nazwy scenariuszy są w docs/attacks.md.
// REQ: SAFE-009
func TestAttackCatalog(t *testing.T) {
	t.Run("password guessing on one account", func(t *testing.T) {
		// Napastnik zna login i przez dobę co sekundę próbuje kolejnego hasła, każdą próbę z innego adresu.
		s := newSite(t, password.Config{})
		verified, waits := 0, 0
		for i := range 24 * 3600 {
			before := s.hashed.Load()
			status := s.client(fmt.Sprintf("198.51.%d.%d", i/250%250, i%250+1)).login(victim, fmt.Sprintf("guess number %d of the list", i), "")
			if s.hashed.Load() != before {
				verified++
			}
			switch status {
			case http.StatusUnauthorized:
			case http.StatusTooManyRequests:
				waits++
			default:
				t.Fatalf("guess %d: status %d", i, status)
			}
			s.now = s.now.Add(time.Second)
		}
		// 4 próby od razu, potem opóźnienia 30 s, 60 s, ... do godziny: w dobę mieści się około 30 sprawdzeń
		if verified > 40 || waits < 86000 {
			t.Errorf("in 24 hours %d guesses were checked against the hash and %d were turned away", verified, waits)
		}
		// właściciel z prawdziwym hasłem też czeka (znane ograniczenie), ale po upływie opóźnienia wchodzi
		s.now = s.now.Add(time.Hour + time.Second)
		if status := s.client(victimIP).login(victim, victimPass, ""); status != http.StatusOK {
			t.Errorf("the owner after the delay: %d", status)
		}
	})

	t.Run("password guessing until the lock", func(t *testing.T) {
		// Napastnik czeka cierpliwie po każdej odmowie: po 100 porażkach hasło jest zablokowane do resetu.
		s := newSite(t, password.Config{})
		verified := 0
		for i := 0; verified < 200 && i < 5000; i++ {
			before := s.hashed.Load()
			s.client(fmt.Sprintf("198.51.100.%d", i%250+1)).login(victim, fmt.Sprintf("patient guess %d", i), "")
			if s.hashed.Load() != before {
				verified++
			}
			s.now = s.now.Add(time.Hour + time.Second)
		}
		if verified != 100 {
			t.Errorf("%d guesses were checked before the lock, want 100 (NIST SP 800-63B-4 3.2.2)", verified)
		}
		before := s.hashed.Load()
		if status := s.client(victimIP).login(victim, victimPass, ""); status == http.StatusOK || s.hashed.Load() != before {
			t.Errorf("the right password after the lock: %d", status)
		}
	})

	t.Run("credential stuffing from one address", func(t *testing.T) {
		// Napastnik ma listę par login i hasło z wycieku i próbuje każdej raz, z jednego adresu.
		s := newSite(t, password.Config{})
		c := s.client(attackerIP)
		verified := 0
		for i := range 3600 {
			before := s.hashed.Load()
			c.login(fmt.Sprintf("user%d@example.org", i), "password from a breach 2024", "")
			if s.hashed.Load() != before {
				verified++
			}
			s.now = s.now.Add(time.Second)
		}
		if verified > 30 {
			t.Errorf("%d of 3600 pairs were checked in an hour from one address", verified)
		}
		// inny adres nie jest w tym czasie ograniczony
		if status := s.client(victimIP).login(victim, victimPass, ""); status != http.StatusOK {
			t.Errorf("a user at another address: %d", status)
		}
	})

	t.Run("account enumeration at sign-in", func(t *testing.T) {
		// Napastnik porównuje odpowiedzi dla loginu istniejącego, nieistniejącego, zablokowanego i zamkniętego.
		type answer struct {
			status  int
			body    string
			headers string
			hashes  int64
		}
		ask := func(login string) answer {
			s := newSite(t, password.Config{})
			status, body, h := s.client(attackerIP).do("POST", "/login", url.Values{"login": {login}, "password": {"a wrong password 2026 x"}})
			h.Del("Date")
			return answer{status, body, fmt.Sprint(h), s.hashed.Load()}
		}
		want := ask(victim)
		if want.status != http.StatusUnauthorized || want.hashes != 1 {
			t.Fatalf("a wrong password for an existing account: %+v", want)
		}
		for _, login := range []string{"nobody@example.org", "locked@example.org", "closed@example.org"} {
			if got := ask(login); got != want {
				t.Errorf("login %q is told apart: %+v, want %+v", login, got, want)
			}
		}
	})

	t.Run("account enumeration at password reset", func(t *testing.T) {
		s := newSite(t, password.Config{})
		c := s.client(attackerIP)
		st1, body1, h1 := c.do("POST", "/reset/request", url.Values{"login": {victim}})
		st2, body2, h2 := c.do("POST", "/reset/request", url.Values{"login": {"nobody@example.org"}})
		st3, body3, _ := c.do("POST", "/reset/request", url.Values{"login": {"closed@example.org"}})
		h1.Del("Date")
		h2.Del("Date")
		if st1 != http.StatusOK || st1 != st2 || st2 != st3 || body1 != body2 || body2 != body3 || fmt.Sprint(h1) != fmt.Sprint(h2) {
			t.Errorf("the answers differ: %d %q, %d %q, %d %q", st1, body1, st2, body2, st3, body3)
		}
		if len(s.sent) != 1 || s.sent[0].Login != victim {
			t.Errorf("messages sent: %d", len(s.sent))
		}
	})

	t.Run("session fixation", func(t *testing.T) {
		// Napastnik podkłada ofierze ciasteczko sesji przed logowaniem: własną ważną sesję albo zmyślony token.
		s := newSite(t, password.Config{})
		attacker := s.client(attackerIP)
		if attacker.login(otherVictim, victimPass, "") != http.StatusOK {
			t.Fatal("the attacker could not sign in to the own account")
		}
		for _, planted := range []string{attacker.cookies[cookieName], strings.Repeat("A", 43)} {
			v := s.client(victimIP)
			v.cookies[cookieName] = planted
			// formularz logowania wyświetlony w podłożonej sesji niesie jej token CSRF
			form := url.Values{"login": {victim}, "password": {victimPass}, "csrf_token": {v.csrf()}}
			if status, _, _ := v.do("POST", "/login", form); status != http.StatusOK {
				t.Fatalf("the victim could not sign in: %d", status)
			}
			if v.cookies[cookieName] == planted || len(v.cookies[cookieName]) != 43 {
				t.Error("the session token was not replaced at sign-in")
			}
			// napastnik używa tokenu, który podłożył
			a := s.client(attackerIP)
			a.cookies[cookieName] = planted
			if _, page, _ := a.do("GET", "/account", nil); strings.Contains(page, "account-1") {
				t.Error("the planted token gives the account of the victim")
			}
		}
	})

	t.Run("cross-site request forgery", func(t *testing.T) {
		s := newSite(t, password.Config{})
		v := s.client(victimIP)
		v.login(victim, victimPass, "")
		token := v.csrf()
		if len(token) != 43 {
			t.Fatalf("no CSRF token on the page: %q", token)
		}
		refused := func(name string, form url.Values, headers ...string) {
			t.Helper()
			before := s.notes.Load()
			if status, _, _ := v.do("POST", "/account/note", form, headers...); status != http.StatusForbidden || s.notes.Load() != before {
				t.Errorf("%s: status %d, state changed %v", name, status, s.notes.Load() != before)
			}
		}
		good := url.Values{"csrf_token": {token}}
		// strona napastnika wysyła formularz z przeglądarki ofiary: ciasteczko jedzie, tokenu napastnik nie zna
		refused("a form from another site", url.Values{}, "Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example")
		refused("another site, old browser without Sec-Fetch-Site", url.Values{}, "Sec-Fetch-Site", "", "Origin", "https://evil.example")
		refused("a sibling subdomain", url.Values{}, "Sec-Fetch-Site", "same-site", "Origin", "https://blog.example.org")
		// nawet z poprawnym tokenem żądanie z innej witryny nie przechodzi
		refused("another site with a stolen token", good, "Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example")
		refused("the same site without a token", url.Values{})
		refused("the same site with a wrong token", url.Values{"csrf_token": {strings.Repeat("B", 43)}})
		a := s.client(attackerIP)
		a.login(otherVictim, victimPass, "")
		refused("the token of another session", url.Values{"csrf_token": {a.csrf()}})
		// logowanie z innej witryny (login CSRF): ofiara nie zostaje zalogowana na konto napastnika
		fresh := s.client(victimIP)
		if status, _, _ := fresh.do("POST", "/login", url.Values{"login": {otherVictim}, "password": {victimPass}}, "Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"); status != http.StatusForbidden || len(fresh.cookies) != 0 {
			t.Errorf("a sign-in from another site: %d, cookies %v", status, fresh.cookies)
		}
		// logowanie metodą GET (obrazek na stronie napastnika) nie działa nawet, gdy aplikacja by je wystawiła
		if status, _, _ := fresh.do("GET", "/login?login="+url.QueryEscape(victim)+"&password="+url.QueryEscape(victimPass), nil); status != http.StatusMethodNotAllowed || len(fresh.cookies) != 0 {
			t.Errorf("a sign-in with GET: %d", status)
		}
		// prawdziwy użytkownik: formularz z tokenem i żądanie HTMX z tokenem w nagłówku przechodzą
		if status, _, _ := v.do("POST", "/account/note", good); status != http.StatusOK {
			t.Errorf("the form of the application: %d", status)
		}
		if status, _, _ := v.do("POST", "/account/note", url.Values{}, "HX-Request", "true", "X-CSRF-Token", token); status != http.StatusOK {
			t.Errorf("a request of HTMX: %d", status)
		}
		if s.notes.Load() != 2 {
			t.Errorf("the state changed %d times, want 2", s.notes.Load())
		}
	})

	t.Run("replay of a one-time code", func(t *testing.T) {
		// Napastnik zna hasło i podejrzał kod (przez ramię, na fałszywej stronie); używa go zaraz po ofierze.
		s := newSite(t, password.Config{})
		v := s.client(victimIP)
		v.login(victim, victimPass, "")
		secret := s.enableTOTP(v)
		code := totp.At(secret, s.now, totp.Params{})
		if status := s.client(victimIP).login(victim, victimPass, code); status != http.StatusOK {
			t.Fatalf("the victim with a fresh code: %d", status)
		}
		for _, wait := range []time.Duration{0, 20 * time.Second, 30 * time.Second} {
			s.now = s.now.Add(wait)
			a := s.client(attackerIP)
			if status := a.login(victim, victimPass, code); status == http.StatusOK || len(a.cookies) != 0 {
				t.Errorf("the code worked a second time, %v later", wait)
			}
		}
		// kod wcześniejszy od ostatnio przyjętego też nie działa, choć mieści się w oknie
		s.now = s.now.Add(time.Minute)
		newer := totp.At(secret, s.now, totp.Params{})
		older := totp.At(secret, s.now.Add(-30*time.Second), totp.Params{})
		if status := s.client(victimIP).login(victim, victimPass, newer); status != http.StatusOK {
			t.Fatalf("the victim with the next code: %d", status)
		}
		if status := s.client(attackerIP).login(victim, victimPass, older); status == http.StatusOK {
			t.Error("a code older than the last accepted one worked")
		}
		// bez kodu samo hasło nie wystarcza
		if status := s.client(attackerIP).login(victim, victimPass, ""); status == http.StatusOK {
			t.Error("the password alone signed in to an account with a second factor")
		}
	})

	t.Run("guessing a one-time code", func(t *testing.T) {
		// Napastnik zna hasło i zgaduje kod: ma tyle prób, co przy haśle, potem czeka coraz dłużej.
		s := newSite(t, password.Config{})
		v := s.client(victimIP)
		v.login(victim, victimPass, "")
		secret := s.enableTOTP(v)
		tried := 0
		for i := range 3600 {
			guess := fmt.Sprintf("%06d", i)
			if guess == totp.At(secret, s.now, totp.Params{}) || guess == totp.At(secret, s.now.Add(-30*time.Second), totp.Params{}) || guess == totp.At(secret, s.now.Add(30*time.Second), totp.Params{}) {
				continue
			}
			status := s.client(fmt.Sprintf("198.51.100.%d", i%250+1)).login(victim, victimPass, guess)
			if status == http.StatusOK {
				t.Fatalf("a wrong code signed in: %s", guess)
			}
			if status == http.StatusUnauthorized {
				tried++
			}
			s.now = s.now.Add(time.Second)
		}
		if tried > 20 {
			t.Errorf("%d codes were checked in an hour", tried)
		}
	})

	t.Run("reuse of a reset token", func(t *testing.T) {
		s := newSite(t, password.Config{})
		c := s.client(victimIP)
		c.do("POST", "/reset/request", url.Values{"login": {victim}})
		c.do("POST", "/reset/request", url.Values{"login": {victim}})
		if len(s.sent) != 2 {
			t.Fatalf("%d messages", len(s.sent))
		}
		first, second := s.sent[0].Token, s.sent[1].Token
		const next = "nowe haslo po resecie 2026 abc"
		reset := func(token, pw string) int {
			status, _, _ := s.client(attackerIP).do("POST", "/reset", url.Values{"token": {token}, "password": {pw}})
			return status
		}
		// ofiara ma otwartą sesję; reset ma ją zakończyć
		v := s.client(victimIP)
		v.login(victim, victimPass, "")
		if reset(second, next) != http.StatusOK {
			t.Fatal("the reset with a fresh token failed")
		}
		if reset(second, "haslo napastnika 2026 qwerty z") == http.StatusOK {
			t.Error("the token worked twice")
		}
		if reset(first, "haslo napastnika 2026 qwerty z") == http.StatusOK {
			t.Error("an earlier token of the same account worked after the reset")
		}
		if reset(strings.Repeat("A", len(second)), "haslo napastnika 2026 qwerty z") == http.StatusOK {
			t.Error("a made-up token worked")
		}
		if status, _, _ := v.do("GET", "/account", nil); status == http.StatusOK {
			t.Error("a session from before the reset survived it")
		}
		if s.client(victimIP).login(victim, next, "") != http.StatusOK || s.client(attackerIP).login(victim, victimPass, "") == http.StatusOK {
			t.Error("after the reset the new password does not work or the old one still does")
		}
		// token po terminie
		c.do("POST", "/reset/request", url.Values{"login": {otherVictim}})
		late := s.sent[len(s.sent)-1].Token
		s.now = s.now.Add(31 * time.Minute)
		if reset(late, next) == http.StatusOK {
			t.Error("a token worked after 31 minutes")
		}
		// tokenu nie ma w magazynie w postaci jawnej: zrzut kont i tokenów go nie zawiera
		if rt, err := s.mem.ResetToken(ctx, store.TokenHash{}); err == nil {
			t.Errorf("an empty hash finds a token: %+v", rt)
		}
	})

	t.Run("stolen cookie after sign-out", func(t *testing.T) {
		s := newSite(t, password.Config{})
		v := s.client(victimIP)
		v.login(victim, victimPass, "")
		stolen := v.cookies[cookieName]
		token := v.csrf()
		thief := s.client(attackerIP)
		thief.cookies[cookieName] = stolen
		if status, _, _ := thief.do("GET", "/account", nil); status != http.StatusOK {
			t.Fatalf("the test is wrong: a stolen cookie of a live session gives %d", status)
		}
		if status, _, _ := v.do("POST", "/logout", url.Values{"csrf_token": {token}}); status != http.StatusOK {
			t.Fatalf("sign-out: %d", status)
		}
		thief.cookies[cookieName] = stolen
		if status, page, _ := thief.do("GET", "/account", nil); status == http.StatusOK || strings.Contains(page, "account-1") {
			t.Errorf("the cookie works after sign-out: %d", status)
		}
		// to samo po limicie bezczynności i po limicie bezwzględnym
		v.login(victim, victimPass, "")
		stolen = v.cookies[cookieName]
		s.now = s.now.Add(31 * time.Minute)
		thief.cookies[cookieName] = stolen
		if status, _, _ := thief.do("GET", "/account", nil); status == http.StatusOK {
			t.Error("the cookie works after 31 idle minutes")
		}
		v.login(victim, victimPass, "")
		stolen = v.cookies[cookieName]
		for range 13 * 3 { // aktywność co 20 minut przez 13 godzin
			s.now = s.now.Add(20 * time.Minute)
			thief.cookies[cookieName] = stolen
			thief.do("GET", "/account", nil)
		}
		thief.cookies[cookieName] = stolen
		if status, _, _ := thief.do("GET", "/account", nil); status == http.StatusOK {
			t.Error("an active session outlived the absolute limit of 12 hours")
		}
	})

	t.Run("resource exhaustion by hashing", func(t *testing.T) {
		// Napastnik wysyła naraz wiele logowań, żeby zająć pamięć i procesory haszowaniem.
		s := newSite(t, password.Config{Params: password.Params{Memory: 32 * 1024, Time: 3, Parallelism: 1}, MaxConcurrent: 2, MaxWait: -1})
		var wg sync.WaitGroup
		var busy, answered atomic.Int64
		for i := range 24 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				switch s.client(fmt.Sprintf("198.51.100.%d", i+1)).login(fmt.Sprintf("user%d@example.org", i), "any password at all 2026", "") {
				case http.StatusServiceUnavailable:
					busy.Add(1)
				case http.StatusUnauthorized:
					answered.Add(1)
				}
			}()
		}
		wg.Wait()
		if busy.Load() == 0 || answered.Load() == 0 || busy.Load()+answered.Load() != 24 {
			t.Errorf("24 sign-ins at once with 2 hashing slots: %d hashed, %d turned away", answered.Load(), busy.Load())
		}
		// odmowa z powodu zajętości nie liczy się jako nieudana próba: właściciel nie zostaje przez nią opóźniony
		for range 20 {
			if status := s.client(victimIP).login(victim, victimPass, ""); status == http.StatusOK {
				return
			} else if status != http.StatusServiceUnavailable {
				t.Fatalf("the owner after the burst: %d", status)
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Error("the owner could not sign in after the burst")
	})

	t.Run("oversized input", func(t *testing.T) {
		// Hasło i login o rozmiarze megabajta nie docierają do hashera ani do magazynu.
		s := newSite(t, password.Config{})
		huge := strings.Repeat("a", 1<<20)
		if status := s.client(attackerIP).login(victim, huge, ""); status == http.StatusOK || s.hashed.Load() > 1 {
			t.Errorf("a password of 1 MB: %d", status)
		}
		if status := s.client(attackerIP).login(huge, victimPass, ""); status == http.StatusOK {
			t.Errorf("a login of 1 MB: %d", status)
		}
		c := s.client(attackerIP)
		c.cookies[cookieName] = huge
		if status, _, _ := c.do("GET", "/account", nil); status == http.StatusOK {
			t.Error("a cookie of 1 MB gave a session")
		}
	})
}
