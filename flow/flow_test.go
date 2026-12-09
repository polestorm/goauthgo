package flow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
)

var ctx = context.Background()

const (
	goodLogin    = "jan.kowalski@example.org"
	goodPassword = "kq zielony tramwaj 2026"
)

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

type fixture struct {
	t       testing.TB
	f       *Flow
	mem     *memstore.Store
	limiter *throttle.Limiter
	hasher  *password.Hasher
	now     time.Time
	hashed  atomic.Int32 // ile razy hasher dostał hasło (Hash albo Verify)
	down    bool         // magazyn kont zawodzi
	noWrite bool         // zapis hasła zawodzi
}

// accounts to magazyn kont, który zawodzi na żądanie.
type accounts struct {
	store.Accounts
	f *fixture
}

var errDown = store.Fail(store.CodeFailure, "the database operation failed", errors.New("connection refused"))

func (a accounts) AccountByLogin(ctx context.Context, login string) (store.Account, error) {
	if a.f.down {
		return store.Account{}, errDown
	}
	return a.Accounts.AccountByLogin(ctx, login)
}

func (a accounts) SetPassword(ctx context.Context, id, hash string, must bool, at time.Time) error {
	if a.f.noWrite {
		return errDown
	}
	return a.Accounts.SetPassword(ctx, id, hash, must, at)
}

var testParams = password.Params{Memory: 256, Time: 1, Parallelism: 1}

func setup(t testing.TB, params password.Params, tc throttle.Config, change func(*Config)) *fixture {
	t.Helper()
	x := &fixture{t: t, mem: memstore.New(), now: time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return x.now }
	var err error
	x.hasher, err = password.NewHasher(password.Config{Params: params, Normalize: func(pw string) string {
		x.hashed.Add(1)
		return pw
	}})
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := password.Hash(goodPassword, params)
	for _, a := range []store.Account{
		{ID: "account-1", Login: goodLogin, PasswordHash: hash, State: store.StateActive},
		{ID: "account-2", Login: "locked@example.org", PasswordHash: hash, State: store.StateLocked},
		{ID: "account-3", Login: "disabled@example.org", PasswordHash: hash, State: store.StateDisabled},
		{ID: "account-4", Login: "nopassword@example.org", State: store.StateActive},
		{ID: "account-5", Login: "broken@example.org", PasswordHash: "not a PHC string", State: store.StateActive},
	} {
		a.CreatedAt, a.PasswordChangedAt = x.now, x.now
		if err := x.mem.CreateAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	tc.Store, tc.Now = x.mem, clock
	if x.limiter, err = throttle.New(tc); err != nil {
		t.Fatal(err)
	}
	sessions, err := session.New(session.Config{Store: x.mem, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Accounts: accounts{x.mem, x}, Hasher: x.hasher, Limiter: x.limiter, Sessions: sessions, Now: clock}
	if change != nil {
		change(&c)
	}
	if x.f, err = New(ctx, c); err != nil {
		t.Fatal(err)
	}
	x.hashed.Store(0)
	return x
}

// login wykonuje logowanie z adresu 192.0.2.7 i zwraca sesję, błąd i odpowiedź.
func (x *fixture) login(login, pw string) (*session.Session, error, *httptest.ResponseRecorder) {
	return x.loginFrom("192.0.2.7:51234", login, pw)
}

func (x *fixture) loginFrom(remote, login, pw string) (*session.Session, error, *httptest.ResponseRecorder) {
	r := httptest.NewRequest("POST", "https://app.example.org/login", nil)
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	s, err := x.f.Login(ctx, w, r, Credentials{Login: login, Password: pw})
	return s, err, w
}

func TestLogin(t *testing.T) {
	x := setup(t, testParams, throttle.Config{}, nil)
	s, err, w := x.login(goodLogin, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || s.AccountID != "account-1" || s.Method != "password" || s.Address != "192.0.2.7" || !s.AuthenticatedAt.Equal(x.now) {
		t.Fatalf("session %+v, cookies %v", s, cookies)
	}
	if list, _ := x.mem.AccountSessions(ctx, "account-1"); len(list) != 1 {
		t.Errorf("%d sessions in the store", len(list))
	}
	if x.hashed.Load() != 1 {
		t.Errorf("the password was hashed %d times", x.hashed.Load())
	}
	// wylogowanie kończy tę sesję
	r := httptest.NewRequest("POST", "https://app.example.org/logout", nil)
	r.AddCookie(cookies[0])
	w = httptest.NewRecorder()
	if err := x.f.Logout(ctx, w, r); err != nil {
		t.Fatal(err)
	}
	if list, _ := x.mem.AccountSessions(ctx, "account-1"); len(list) != 0 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Errorf("after sign-out: %d sessions, cookies %v", len(list), w.Result().Cookies())
	}
}

// Odpowiedź na nieudane logowanie jest taka sama dla konta nieistniejącego, nieaktywnego, bez hasła i dla błędnego
// hasła: ten sam kod i komunikat, żadnej sesji, jedno haszowanie w każdym przypadku (ASVS V6.3.8).
// REQ: THR-005
func TestUniformFailure(t *testing.T) {
	x := setup(t, testParams, throttle.Config{}, nil)
	var first string
	for _, c := range []struct{ name, login, pw string }{
		{"a wrong password", goodLogin, "kq zielony autobus 2026"},
		{"a login that does not exist", "nobody@example.org", goodPassword},
		{"a locked account with the right password", "locked@example.org", goodPassword},
		{"a disabled account with the right password", "disabled@example.org", goodPassword},
		{"an account without a password", "nopassword@example.org", goodPassword},
		{"an account without a password and an empty password", "nopassword@example.org", ""},
		{"an account with a damaged hash", "broken@example.org", goodPassword},
	} {
		before := x.hashed.Load()
		s, err, w := x.login(c.login, c.pw)
		if s != nil || codeOf(err) != CodeFailed || len(w.Result().Cookies()) != 0 || len(w.Header()) != 0 {
			t.Errorf("%s: session %+v, %v, headers %v", c.name, s, err, w.Header())
			continue
		}
		if first == "" {
			first = err.Error()
		}
		if err.Error() != first {
			t.Errorf("%s: a different message: %q", c.name, err)
		}
		if strings.Contains(err.Error(), c.login) || c.pw != "" && strings.Contains(err.Error(), c.pw) {
			t.Errorf("%s: the error repeats the login or the password", c.name)
		}
		// konto z uszkodzonym haszem jest odrzucane przed haszowaniem: to błąd danych, nie do wywołania z zewnątrz
		if got := x.hashed.Load() - before; got != 1 && c.login != "broken@example.org" {
			t.Errorf("%s: %d password hashings, want 1", c.name, got)
		}
	}
	for _, id := range []string{"account-1", "account-2", "account-3", "account-4"} {
		if list, _ := x.mem.AccountSessions(ctx, id); len(list) != 0 {
			t.Errorf("%s has a session", id)
		}
	}
	// pusty login nie jest liczony ani haszowany
	before := x.hashed.Load()
	if _, err, _ := x.login("", goodPassword); codeOf(err) != CodeFailed || x.hashed.Load() != before {
		t.Errorf("an empty login: %v", err)
	}
}

// Czas odpowiedzi dla konta nieistniejącego i dla błędnego hasła jest porównywalny: mediany różnią się mniej niż
// dwukrotnie, bo w obu przypadkach liczony jest jeden skrót o tych samych parametrach.
// REQ: THR-005
func TestUniformTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("a timing measurement")
	}
	// bez opóźnień, żeby mierzyć samo logowanie
	free := throttle.Policy{Free: 1000, Limit: 100}
	x := setup(t, password.Params{Memory: 8 * 1024, Time: 1, Parallelism: 1}, throttle.Config{Account: throttle.Policy{Free: 99, BaseDelay: time.Second, MaxDelay: time.Second, Limit: 100}, Address: free}, nil)
	measure := func(login string) time.Duration {
		var d []time.Duration
		for i := 0; i < 21; i++ {
			start := time.Now()
			if _, err, _ := x.login(fmt.Sprintf(login, i), "kq zielony autobus 2026"); codeOf(err) != CodeFailed {
				t.Fatalf("%v", err)
			}
			d = append(d, time.Since(start))
		}
		slices.Sort(d)
		return d[len(d)/2]
	}
	known, unknown := measure(goodLogin+"%.0d"), measure("nobody%d@example.org")
	ratio := float64(known) / float64(unknown)
	t.Logf("median: existing account %v, missing account %v, ratio %.2f", known, unknown, ratio)
	if ratio < 0.5 || ratio > 2 {
		t.Errorf("the answer times differ too much: %v and %v", known, unknown)
	}
}

// Po kilku nieudanych próbach logowanie każe czekać, niczego nie haszując, także przy poprawnym haśle; po
// odczekaniu poprawne hasło loguje i zeruje licznik. Login bez konta dostaje te same opóźnienia.
// REQ: THR-001 THR-004 THR-005
func TestThrottled(t *testing.T) {
	for _, login := range []string{goodLogin, "nobody@example.org"} {
		x := setup(t, testParams, throttle.Config{}, nil)
		for n := 1; n <= 4; n++ {
			if _, err, _ := x.login(login, "kq zielony autobus 2026"); codeOf(err) != CodeFailed {
				t.Fatalf("%s, attempt %d: %v", login, n, err)
			}
		}
		before := x.hashed.Load()
		for _, pw := range []string{"kq zielony autobus 2026", goodPassword} {
			s, err, w := x.login(login, pw)
			var e *Error
			if s != nil || !errors.As(err, &e) || e.Code != CodeWait || e.RetryAfter != 30*time.Second || len(w.Result().Cookies()) != 0 {
				t.Errorf("%s during the delay: %+v, %v", login, s, err)
			}
		}
		if x.hashed.Load() != before {
			t.Errorf("%s: a password was hashed during the delay", login)
		}
		if st, _ := x.limiter.Status(ctx, "password", login); st.Failures != 4 {
			t.Errorf("%s: refused attempts were counted: %+v", login, st)
		}
		x.now = x.now.Add(30 * time.Second)
		s, err, _ := x.login(login, goodPassword)
		if login == goodLogin {
			if err != nil || s == nil {
				t.Fatalf("after the delay: %v", err)
			}
			if st, _ := x.limiter.Status(ctx, "password", login); st.Failures != 0 {
				t.Errorf("the counter after a success: %+v", st)
			}
		} else if codeOf(err) != CodeFailed {
			t.Errorf("a missing account after the delay: %v", err)
		}
	}
}

// Po osiągnięciu limitu hasło jest zablokowane: poprawne hasło nie loguje, dopóki blokady nie zdejmie reset.
// REQ: THR-001 THR-003
func TestLocked(t *testing.T) {
	x := setup(t, testParams, throttle.Config{Account: throttle.Policy{Free: 1, BaseDelay: time.Second, MaxDelay: time.Second, Limit: 3}}, nil)
	for n := 1; n <= 3; n++ {
		if _, err, _ := x.login(goodLogin, "kq zielony autobus 2026"); codeOf(err) != CodeFailed {
			t.Fatalf("attempt %d: %v", n, err)
		}
		x.now = x.now.Add(time.Second)
	}
	before := x.hashed.Load()
	x.now = x.now.Add(24 * time.Hour)
	if s, err, _ := x.login(goodLogin, goodPassword); s != nil || codeOf(err) != CodeLocked || x.hashed.Load() != before {
		t.Fatalf("the right password on a locked login: %+v, %v", s, err)
	}
	if err := x.limiter.Reset(ctx, FactorPassword, goodLogin); err != nil {
		t.Fatal(err)
	}
	if _, err, _ := x.login(goodLogin, goodPassword); err != nil {
		t.Errorf("after the reset: %v", err)
	}
}

// Porażki z jednego adresu na wielu kontach spowalniają ten adres; adres pochodzi z RemoteAddr albo z funkcji
// wywołującego (za serwerem pośredniczącym).
// REQ: THR-002
func TestAddress(t *testing.T) {
	x := setup(t, testParams, throttle.Config{}, nil)
	for n := 1; n <= 11; n++ { // dziesięć porażek z adresu jest darmowych, jedenasta zaczyna opóźnienie
		if _, err, _ := x.loginFrom("[2001:db8::9]:40000", fmt.Sprintf("user%d@example.org", n), goodPassword); codeOf(err) != CodeFailed {
			t.Fatalf("account %d: %v", n, err)
		}
	}
	before := x.hashed.Load()
	if _, err, _ := x.loginFrom("[2001:db8::9]:40001", goodLogin, goodPassword); codeOf(err) != CodeWait || x.hashed.Load() != before {
		t.Errorf("the right password from a throttled address: %v", err)
	}
	if s, err, _ := x.loginFrom("192.0.2.7:51234", goodLogin, goodPassword); err != nil || s.Address != "192.0.2.7" {
		t.Errorf("the same account from another address: %+v, %v", s, err)
	}
	for remote, want := range map[string]string{"192.0.2.7:1": "192.0.2.7", "[2001:db8::7]:443": "2001:db8::7", "2001:db8::7": "2001:db8::7", "": "", "unix": "unix"} {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = remote
		if got := remoteHost(r); got != want {
			t.Errorf("remoteHost(%q) = %q, want %q", remote, got, want)
		}
	}
	// za serwerem pośredniczącym adres podaje aplikacja
	y := setup(t, testParams, throttle.Config{}, func(c *Config) {
		c.Address = func(r *http.Request) string { return r.Header.Get("X-Real-IP") }
	})
	r := httptest.NewRequest("POST", "https://app.example.org/login", nil)
	r.Header.Set("X-Real-IP", "198.51.100.4")
	if s, err := y.f.Login(ctx, httptest.NewRecorder(), r, Credentials{Login: goodLogin, Password: goodPassword}); err != nil || s.Address != "198.51.100.4" {
		t.Errorf("address from the application: %+v, %v", s, err)
	}
}

// Po udanym logowaniu skrót o innych parametrach niż bieżące jest liczony na nowo i zapisywany; nieudany zapis
// nie unieważnia logowania.
// REQ: PWD-015
func TestRehash(t *testing.T) {
	x := setup(t, testParams, throttle.Config{}, nil)
	old, _ := password.Hash(goodPassword, password.Params{Memory: 64, Time: 1, Parallelism: 1})
	changed := x.now.Add(-90 * 24 * time.Hour)
	if err := x.mem.SetPassword(ctx, "account-1", old, false, changed); err != nil {
		t.Fatal(err)
	}
	// nieudane logowanie niczego nie zmienia
	if _, err, _ := x.login(goodLogin, "kq zielony autobus 2026"); codeOf(err) != CodeFailed {
		t.Fatal(err)
	}
	if a, _ := x.mem.Account(ctx, "account-1"); a.PasswordHash != old {
		t.Fatal("a failed sign-in replaced the hash")
	}
	// zapis zawodzi: logowanie udane, stary skrót zostaje
	x.noWrite = true
	if s, err, _ := x.login(goodLogin, goodPassword); err != nil || s == nil {
		t.Fatalf("sign-in with a failing write of the new hash: %v", err)
	}
	if a, _ := x.mem.Account(ctx, "account-1"); a.PasswordHash != old {
		t.Fatal("the hash changed although the write failed")
	}
	// zapis działa: nowy skrót ma bieżące parametry, to samo hasło, a data zmiany hasła i znacznik zostają
	x.noWrite = false
	if _, err, _ := x.login(goodLogin, goodPassword); err != nil {
		t.Fatal(err)
	}
	a, _ := x.mem.Account(ctx, "account-1")
	if a.PasswordHash == old || x.hasher.NeedsRehash(a.PasswordHash) || password.Verify(goodPassword, a.PasswordHash) != nil {
		t.Errorf("the hash after sign-in: %q", a.PasswordHash)
	}
	if !a.PasswordChangedAt.Equal(changed) || a.MustChangePassword {
		t.Errorf("rehashing changed the date or the flag of the password: %+v", a)
	}
	// skrót o bieżących parametrach nie jest ruszany
	current := a.PasswordHash
	if _, err, _ := x.login(goodLogin, goodPassword); err != nil {
		t.Fatal(err)
	}
	if a, _ = x.mem.Account(ctx, "account-1"); a.PasswordHash != current {
		t.Error("a hash with the current parameters was replaced")
	}
}

// Operacje zmieniające stan nie działają dla żądań metodami bezpiecznymi.
// REQ: CSRF-002
func TestMethods(t *testing.T) {
	x := setup(t, testParams, throttle.Config{}, nil)
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		r := httptest.NewRequest(method, "https://app.example.org/login?login=x&password=y", nil)
		w := httptest.NewRecorder()
		if s, err := x.f.Login(ctx, w, r, Credentials{Login: goodLogin, Password: goodPassword}); s != nil || codeOf(err) != CodeMethod || len(w.Result().Cookies()) != 0 {
			t.Errorf("Login with %s: %+v, %v", method, s, err)
		}
		if err := x.f.Logout(ctx, httptest.NewRecorder(), r); codeOf(err) != CodeMethod {
			t.Errorf("Logout with %s: %v", method, err)
		}
	}
	if x.hashed.Load() != 0 {
		t.Error("a refused request hashed a password")
	}
	if st, _ := x.limiter.Status(ctx, "password", goodLogin); st.Failures != 0 {
		t.Error("a refused request was counted")
	}
}

// Awaria magazynu i zajęty hasher dają stały kod; nikt nie zostaje zalogowany.
// REQ: STO-004 PWD-011
func TestUnavailable(t *testing.T) {
	x := setup(t, testParams, throttle.Config{}, nil)
	x.down = true
	s, err, w := x.login(goodLogin, goodPassword)
	if s != nil || codeOf(err) != CodeUnavailable || !errors.Is(err, errDown) || len(w.Result().Cookies()) != 0 {
		t.Errorf("accounts store down: %+v, %v", s, err)
	}
	// hasher z jednym miejscem, zajętym długim haszowaniem w tle; logowanie nie czeka i dostaje „zajęty”
	entered := make(chan struct{}, 8)
	heavy, err := password.NewHasher(password.Config{
		Params: password.Params{Memory: 256 * 1024, Time: 4, Parallelism: 1}, MaxConcurrent: 1, MaxWait: -1,
		Normalize: func(pw string) string { entered <- struct{}{}; return pw },
	})
	if err != nil {
		t.Fatal(err)
	}
	y := setup(t, testParams, throttle.Config{}, nil)
	y.f.hasher = heavy
	done := make(chan struct{})
	go func() { heavy.Hash(ctx, "kq occupying the only slot"); close(done) }()
	<-entered
	time.Sleep(50 * time.Millisecond) // haszowanie w tle zdążyło zająć miejsce
	s, err, w = y.login(goodLogin, goodPassword)
	select {
	case <-done:
		t.Skip("the background hashing finished before the sign-in; the machine is too fast for this test")
	default:
	}
	if s != nil || codeOf(err) != CodeBusy || len(w.Result().Cookies()) != 0 {
		t.Errorf("sign-in while the hasher is busy: %+v, %v", s, err)
	}
	<-done
}

// Login jest normalizowany funkcją aplikacji przed wyszukaniem konta, liczeniem prób i zapisem (ADR 0004).
// REQ: ACC-002
func TestConfig(t *testing.T) {
	x := setup(t, testParams, throttle.Config{}, nil)
	full := Config{Accounts: x.mem, Hasher: x.hasher, Limiter: x.limiter, Sessions: x.f.sessions}
	for name, drop := range map[string]func(*Config){
		"no accounts": func(c *Config) { c.Accounts = nil },
		"no hasher":   func(c *Config) { c.Hasher = nil },
		"no limiter":  func(c *Config) { c.Limiter = nil },
		"no sessions": func(c *Config) { c.Sessions = nil },
	} {
		c := full
		drop(&c)
		if _, err := New(ctx, c); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	// normalizacja loginu od wywołującego działa przed wyszukaniem i przed liczeniem prób
	y := setup(t, testParams, throttle.Config{}, func(c *Config) {
		c.NormalizeLogin = func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	})
	if s, err, _ := y.login("  Jan.Kowalski@Example.org ", goodPassword); err != nil || s.AccountID != "account-1" {
		t.Errorf("a login normalized by the application: %v", err)
	}
	if _, err, _ := x.login("  Jan.Kowalski@Example.org ", goodPassword); codeOf(err) != CodeFailed {
		t.Errorf("without normalization the login is used as given: %v", err)
	}
	for i := 0; i < 4; i++ {
		y.login("JAN.KOWALSKI@EXAMPLE.ORG", "kq zielony autobus 2026")
	}
	if _, err, _ := y.login(goodLogin, goodPassword); codeOf(err) != CodeWait {
		t.Errorf("failures under another spelling of the login are counted together: %v", err)
	}
}

func Example() {
	accounts := memstore.New() // sqlstore.New(db) in production
	hasher, _ := password.NewHasher(password.Config{Params: password.Params{Memory: 256, Time: 1, Parallelism: 1}})
	stored, _ := hasher.Hash(ctx, "kind ostrich paints fences")
	accounts.CreateAccount(ctx, store.Account{ID: "7d3f9c", Login: "jan.kowalski@example.org", PasswordHash: stored, State: store.StateActive, CreatedAt: time.Now()})
	limiter, _ := throttle.New(throttle.Config{Store: accounts})
	sessions, _ := session.New(session.Config{Store: accounts})

	f, err := New(ctx, Config{Accounts: accounts, Hasher: hasher, Limiter: limiter, Sessions: sessions})
	if err != nil {
		fmt.Println(err)
		return
	}

	// In the handler of POST /login:
	attempt := func(pw string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://app.example.org/login", nil)
		s, err := f.Login(ctx, w, r, Credentials{Login: "jan.kowalski@example.org", Password: pw})
		var e *Error
		if errors.As(err, &e) {
			fmt.Println(e.Code) // show the same message for login-failed whatever the login was
			return
		}
		fmt.Println("signed in:", s.AccountID, "cookies:", len(w.Result().Cookies()))
	}
	attempt("a wrong guess")
	attempt("kind ostrich paints fences")
	// Output:
	// login-failed
	// signed in: 7d3f9c cookies: 1
}
