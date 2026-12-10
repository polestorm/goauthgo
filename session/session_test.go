package session

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/store"
)

var ctx = context.Background()

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// clock to zegar testów: czas płynie tylko wtedy, gdy test go przesunie.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

// counting liczy odczyty sesji z magazynu.
type counting struct {
	store.Sessions
	reads atomic.Int32
}

func (c *counting) Session(ctx context.Context, h store.TokenHash) (store.Session, error) {
	c.reads.Add(1)
	return c.Sessions.Session(ctx, h)
}

type fixture struct {
	t     testing.TB
	m     *Manager
	mem   *memstore.Store
	store *counting
	clock *clock
}

func setup(t testing.TB, c Config) *fixture {
	t.Helper()
	f := &fixture{t: t, mem: memstore.New(), clock: &clock{t: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)}}
	for _, id := range []string{"account-1", "account-2"} {
		if err := f.mem.CreateAccount(ctx, store.Account{ID: id, Login: id + "@example.org", State: store.StateActive, CreatedAt: f.clock.t}); err != nil {
			t.Fatal(err)
		}
	}
	f.store = &counting{Sessions: f.mem}
	c.Store, c.Now = f.store, f.clock.now
	m, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	f.m = m
	return f
}

// request buduje żądanie z podanymi ciasteczkami sesji (puste: bez ciasteczka).
func request(cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "https://app.example.org/", nil)
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	return r
}

// start loguje konto i zwraca ciasteczko, które dostała przeglądarka.
func (f *fixture) start(account string, carried ...*http.Cookie) *http.Cookie {
	f.t.Helper()
	w := httptest.NewRecorder()
	if _, err := f.m.Start(ctx, w, request(carried...), Start{AccountID: account, Method: "password", Address: "192.0.2.7"}); err != nil {
		f.t.Fatal(err)
	}
	return onlyCookie(f.t, w)
}

func onlyCookie(t testing.TB, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cs := w.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("%d cookies set, want 1: %v", len(cs), w.Header())
	}
	return cs[0]
}

func (f *fixture) load(c *http.Cookie) (*Session, Code) {
	s, err := f.m.Load(ctx, request(c))
	return s, codeOf(err)
}

// Token ma 256 losowych bitów i powstaje dla każdej sesji od nowa; magazyn dostaje wyłącznie jego skrót SHA-256
// (ASVS V7.2.2, V7.2.3; NIST pkt 5.1).
// REQ: SES-001
func TestToken(t *testing.T) {
	f := setup(t, Config{})
	seen := map[string]bool{}
	for i := 0; i < 500; i++ {
		c := f.start("account-1")
		if len(c.Value) != 43 || seen[c.Value] {
			t.Fatalf("token %d: length %d, repeated %v", i, len(c.Value), seen[c.Value])
		}
		seen[c.Value] = true
	}
	c := f.start("account-2")
	raw, err := tokenEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		t.Fatalf("the token is not 32 bytes in Base64: %v", err)
	}
	list, _ := f.mem.AccountSessions(ctx, "account-2")
	if len(list) != 1 || list[0].TokenHash != sha256.Sum256(raw) {
		t.Fatalf("the store does not hold the session under the SHA-256 hash of the token: %+v", list)
	}
	// nic w rekordzie magazynu nie zawiera tokenu ani jego bajtów
	rec := list[0]
	for _, field := range []string{rec.AccountID, rec.Method, rec.Address, string(rec.TokenHash[:])} {
		if strings.Contains(field, c.Value) || strings.Contains(field, string(raw)) {
			t.Error("the store record holds the token")
		}
	}
	// losowość: w 500 tokenach każdy z 32 bajtów przyjmuje wiele wartości
	for pos := 0; pos < 32; pos++ {
		values := map[byte]bool{}
		for tok := range seen {
			b, _ := tokenEncoding.DecodeString(tok)
			values[b[pos]] = true
		}
		if len(values) < 100 {
			t.Errorf("byte %d of the token takes only %d values in 500 tokens", pos, len(values))
		}
	}
}

// Ciasteczko: przedrostek __Host-, Secure, HttpOnly, Path=/, SameSite=Lax (opcja Strict), bez Domain, tylko
// nieprzezroczysty token; token trafia do klienta wyłącznie w Set-Cookie (ASVS V3.3.1–V3.3.4, NIST pkt 5.1.1).
// REQ: SES-002
func TestCookie(t *testing.T) {
	f := setup(t, Config{})
	w := httptest.NewRecorder()
	if _, err := f.m.Start(ctx, w, request(), Start{AccountID: "account-1", Method: "password"}); err != nil {
		t.Fatal(err)
	}
	c := onlyCookie(t, w)
	if c.Name != "__Host-session" || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie attributes: %+v", c)
	}
	if c.MaxAge != 0 || !c.Expires.IsZero() {
		t.Errorf("the default cookie is not a session cookie: %+v", c)
	}
	header := w.Header().Get("Set-Cookie")
	if header != "__Host-session="+c.Value+"; Path=/; HttpOnly; Secure; SameSite=Lax" {
		t.Errorf("Set-Cookie: %q", header)
	}
	if strings.Contains(c.Value, "account") || strings.ContainsAny(c.Value, ".=%") {
		t.Errorf("the cookie value is not an opaque token: %q", c.Value)
	}
	// token nie pojawia się nigdzie poza nagłówkiem Set-Cookie
	for name, values := range w.Header() {
		if name != "Set-Cookie" && strings.Contains(strings.Join(values, " "), c.Value) {
			t.Errorf("header %s holds the token", name)
		}
	}
	if strings.Contains(w.Body.String(), c.Value) {
		t.Error("the body holds the token")
	}
	if len(c.Name)+len(c.Value) > 4096 {
		t.Error("the cookie is too large for a browser")
	}

	strict := setup(t, Config{Strict: true, CookieName: "__Host-qms"})
	if c := strict.start("account-1"); c.SameSite != http.SameSiteStrictMode || c.Name != "__Host-qms" {
		t.Errorf("strict cookie: %+v", c)
	}
	// trwałe ciasteczko żyje do limitu bezwzględnego, także po odnowieniu w trakcie sesji
	persistent := setup(t, Config{Persistent: true, AbsoluteTimeout: 8 * time.Hour})
	if c := persistent.start("account-1"); c.MaxAge != 8*3600 {
		t.Errorf("persistent cookie: Max-Age %d", c.MaxAge)
	}
	// wylogowanie każe przeglądarce usunąć ciasteczko o tych samych atrybutach
	w = httptest.NewRecorder()
	if err := f.m.End(ctx, w, request(c)); err != nil {
		t.Fatal(err)
	}
	if got := w.Header().Get("Set-Cookie"); got != "__Host-session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" {
		t.Errorf("clearing Set-Cookie: %q", got)
	}
}

// Limit bezczynności jest egzekwowany po stronie serwera; aktywność go przesuwa (ASVS V7.3.1, NIST pkt 5.2).
// REQ: SES-003
func TestIdleTimeout(t *testing.T) {
	f := setup(t, Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 24 * time.Hour})
	c := f.start("account-1")
	// aktywność co 20 minut utrzymuje sesję dłużej niż limit bezczynności
	for i := 0; i < 6; i++ {
		f.clock.advance(20 * time.Minute)
		s, code := f.load(c)
		if code != "" {
			t.Fatalf("after %d active periods: %q", i+1, code)
		}
		if !s.LastSeenAt.Equal(f.clock.t) || !s.ExpiresAt.Equal(f.clock.t.Add(30*time.Minute)) {
			t.Errorf("activity not recorded: %+v at %v", s, f.clock.t)
		}
	}
	// tuż przed limitem sesja działa, dokładnie w chwili limitu już nie
	f.clock.advance(30*time.Minute - time.Second)
	if _, code := f.load(c); code != "" {
		t.Fatalf("a second before the limit: %q", code)
	}
	f.clock.advance(30 * time.Minute)
	if _, code := f.load(c); code != CodeExpired {
		t.Fatalf("at the limit: %q", code)
	}
	// wygasła sesja jest usunięta: to samo ciasteczko nie działa także po cofnięciu zegara
	f.clock.advance(-time.Hour)
	if _, code := f.load(c); code != CodeNone {
		t.Errorf("an expired session after the clock went back: %q", code)
	}
	if list, _ := f.mem.AccountSessions(ctx, "account-1"); len(list) != 0 {
		t.Errorf("%d sessions left in the store", len(list))
	}

	// aktywność jest zapisywana najwyżej raz na TouchInterval, a limit liczy się od zapisanej aktywności
	f = setup(t, Config{IdleTimeout: 30 * time.Minute, TouchInterval: 5 * time.Minute})
	c = f.start("account-1")
	f.clock.advance(4 * time.Minute)
	if s, _ := f.load(c); s == nil || !s.LastSeenAt.Equal(f.clock.t.Add(-4*time.Minute)) {
		t.Errorf("activity within the touch interval was written: %+v", s)
	}
	f.clock.advance(time.Minute)
	if s, _ := f.load(c); s == nil || !s.LastSeenAt.Equal(f.clock.t) {
		t.Errorf("activity after the touch interval was not written: %+v", s)
	}
	if m, _ := New(Config{Store: f.mem, IdleTimeout: 5 * time.Minute}); m.touch != 30*time.Second {
		t.Errorf("default touch interval for a 5-minute limit: %v", m.touch)
	}
}

// Limit bezwzględny liczy się od uwierzytelnienia i kończy sesję niezależnie od aktywności (ASVS V7.3.2,
// NIST pkt 5.2).
// REQ: SES-004
func TestAbsoluteTimeout(t *testing.T) {
	f := setup(t, Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 2 * time.Hour})
	c := f.start("account-1")
	started := f.clock.t
	for f.clock.t.Sub(started) < 2*time.Hour-10*time.Minute {
		f.clock.advance(10 * time.Minute)
		s, code := f.load(c)
		if code != "" {
			t.Fatalf("active session %v after sign-in: %q", f.clock.t.Sub(started), code)
		}
		if s.ExpiresAt.After(started.Add(2 * time.Hour)) {
			t.Errorf("ExpiresAt %v is after the absolute limit", s.ExpiresAt)
		}
	}
	f.clock.advance(10 * time.Minute)
	if _, code := f.load(c); code != CodeExpired {
		t.Errorf("an active session at the absolute limit: %q", code)
	}
	if _, code := f.load(c); code != CodeNone {
		t.Errorf("after expiry: %q", code)
	}
}

// Nowy token po zalogowaniu i po ponownym uwierzytelnieniu; poprzedni przestaje działać, także ten podłożony
// przed logowaniem (utrwalenie sesji; ASVS V7.2.4). Ponowne uwierzytelnienie zaczyna oba limity od nowa
// (NIST pkt 5.2).
// REQ: SES-005
func TestRotation(t *testing.T) {
	f := setup(t, Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 2 * time.Hour})

	// atakujący podkłada ofierze własną, ważną sesję; ofiara loguje się z tym ciasteczkiem
	planted := f.start("account-2")
	victim := f.start("account-1", planted)
	if victim.Value == planted.Value {
		t.Fatal("sign-in kept the token the request carried")
	}
	if _, code := f.load(planted); code != CodeNone {
		t.Errorf("the planted token after the victim signed in: %q", code)
	}
	if s, code := f.load(victim); code != "" || s.AccountID != "account-1" {
		t.Errorf("the victim's session: %+v, %q", s, code)
	}
	// podłożona wartość, której serwer nigdy nie wystawił, nie staje się sesją
	forged := &http.Cookie{Name: DefaultCookieName, Value: strings.Repeat("A", 43)}
	fresh := f.start("account-1", forged)
	if fresh.Value == forged.Value {
		t.Fatal("sign-in adopted a token chosen by the client")
	}
	if _, code := f.load(forged); code != CodeNone {
		t.Errorf("a token chosen by the client: %q", code)
	}

	// ponowne uwierzytelnienie: nowy token, stary nie działa, oba limity od nowa
	// sesja podtrzymywana aktywnością przez 100 minut, czyli do 20 minut przed limitem bezwzględnym
	for i := 0; i < 5; i++ {
		f.clock.advance(20 * time.Minute)
		if _, code := f.load(fresh); code != "" {
			t.Fatal(code)
		}
	}
	w := httptest.NewRecorder()
	renewed, err := f.m.Renew(ctx, w, request(fresh), "password+totp")
	if err != nil {
		t.Fatal(err)
	}
	next := onlyCookie(t, w)
	if next.Value == fresh.Value {
		t.Fatal("re-authentication kept the token")
	}
	if _, code := f.load(fresh); code != CodeNone {
		t.Errorf("the token from before the re-authentication: %q", code)
	}
	if renewed.AccountID != "account-1" || renewed.Method != "password+totp" || renewed.Address != "192.0.2.7" || !renewed.AuthenticatedAt.Equal(f.clock.t) {
		t.Errorf("the renewed session: %+v", renewed)
	}
	f.clock.advance(25 * time.Minute) // minęłoby 125 minut od logowania, czyli ponad stary limit bezwzględny
	if _, code := f.load(next); code != "" {
		t.Errorf("the absolute limit did not start anew: %q", code)
	}
	// stary token nie da się odnowić drugi raz
	if _, err := f.m.Renew(ctx, httptest.NewRecorder(), request(fresh), "password"); codeOf(err) != CodeNone {
		t.Errorf("Renew with a replaced token: %v", err)
	}
	// odnowienie wygasłej sesji nie przywraca jej
	f.clock.advance(31 * time.Minute)
	w = httptest.NewRecorder()
	if _, err := f.m.Renew(ctx, w, request(next), "password"); codeOf(err) != CodeExpired || len(w.Result().Cookies()) != 0 {
		t.Errorf("Renew of an expired session: %v, cookies %v", err, w.Result().Cookies())
	}
	if _, err := f.m.Renew(ctx, httptest.NewRecorder(), request(), "password"); codeOf(err) != CodeNone {
		t.Errorf("Renew without a session: %v", err)
	}
}

// Sesja powstaje tylko przez Start: żądanie bez ciasteczka albo z nieznanym tokenem niczego nie tworzy.
// REQ: SES-005
func TestNoSessionWithoutStart(t *testing.T) {
	f := setup(t, Config{})
	for _, r := range []*http.Request{request(), request(&http.Cookie{Name: DefaultCookieName, Value: strings.Repeat("B", 43)})} {
		if _, err := f.m.Load(ctx, r); codeOf(err) != CodeNone {
			t.Errorf("Load: %v", err)
		}
	}
	for _, id := range []string{"account-1", "account-2"} {
		if list, _ := f.mem.AccountSessions(ctx, id); len(list) != 0 {
			t.Errorf("%s has %d sessions", id, len(list))
		}
	}
	for _, s := range []Start{{Method: "password"}, {AccountID: "account-1"}} {
		w := httptest.NewRecorder()
		if _, err := f.m.Start(ctx, w, request(), s); codeOf(err) != CodeInvalid || len(w.Result().Cookies()) != 0 {
			t.Errorf("Start %+v: %v", s, err)
		}
	}
	// konto, którego nie ma w magazynie, nie dostaje sesji ani ciasteczka
	w := httptest.NewRecorder()
	if _, err := f.m.Start(ctx, w, request(), Start{AccountID: "missing", Method: "password"}); codeOf(err) != CodeStore || len(w.Result().Cookies()) != 0 {
		t.Errorf("Start for a missing account: %v", err)
	}
}

// Wylogowanie unieważnia sesję w magazynie: token skopiowany wcześniej nie daje dostępu (ASVS V7.4.1).
// REQ: SES-006
func TestEnd(t *testing.T) {
	f := setup(t, Config{})
	c := f.start("account-1")
	stolen := &http.Cookie{Name: c.Name, Value: c.Value}
	other := f.start("account-1")
	w := httptest.NewRecorder()
	if err := f.m.End(ctx, w, request(c)); err != nil {
		t.Fatal(err)
	}
	if cleared := onlyCookie(t, w); cleared.MaxAge != -1 || cleared.Value != "" {
		t.Errorf("the cookie is not cleared: %+v", cleared)
	}
	if _, code := f.load(stolen); code != CodeNone {
		t.Errorf("a token copied before sign-out: %q", code)
	}
	if _, code := f.load(other); code != "" {
		t.Errorf("another session of the account: %q", code)
	}
	// wylogowanie bez sesji i z nieznanym tokenem też czyści ciasteczko
	for _, r := range []*http.Request{request(), request(stolen), request(&http.Cookie{Name: c.Name, Value: "x"})} {
		w = httptest.NewRecorder()
		if err := f.m.End(ctx, w, r); err != nil || onlyCookie(t, w).MaxAge != -1 {
			t.Errorf("End without a session: %v", err)
		}
	}
}

// Zakończenie pozostałych sesji konta, wszystkich sesji konta i wszystkich sesji (ASVS V7.4.3, V7.4.5).
// REQ: SES-008 SES-011
func TestEndMany(t *testing.T) {
	f := setup(t, Config{})
	a1, a2, a3, b1 := f.start("account-1"), f.start("account-1"), f.start("account-1"), f.start("account-2")
	current, _ := f.load(a2)
	if n, err := f.m.EndOthers(ctx, current); n != 2 || err != nil {
		t.Fatalf("EndOthers: %d, %v", n, err)
	}
	for c, want := range map[*http.Cookie]Code{a1: CodeNone, a2: "", a3: CodeNone, b1: ""} {
		if _, code := f.load(c); code != want {
			t.Errorf("after EndOthers: %q, want %q", code, want)
		}
	}
	f.start("account-1")
	if n, err := f.m.EndAccount(ctx, "account-1"); n != 2 || err != nil {
		t.Errorf("EndAccount: %d, %v", n, err)
	}
	if _, code := f.load(a2); code != CodeNone {
		t.Errorf("after EndAccount: %q", code)
	}
	if _, code := f.load(b1); code != "" {
		t.Errorf("another account after EndAccount: %q", code)
	}
	f.start("account-1")
	if n, err := f.m.EndAll(ctx); n != 2 || err != nil {
		t.Errorf("EndAll: %d, %v", n, err)
	}
	if _, code := f.load(b1); code != CodeNone {
		t.Errorf("after EndAll: %q", code)
	}
}

// Sesja zapisuje sposób uwierzytelnienia i jego czas dokładnie tak, jak podał je wywołujący; zmienia je tylko
// ponowne uwierzytelnienie (NIST pkt 5.1: sesja nie ma wyższego poziomu niż zdarzenie uwierzytelnienia).
// REQ: SES-009
func TestMethod(t *testing.T) {
	f := setup(t, Config{})
	w := httptest.NewRecorder()
	s, err := f.m.Start(ctx, w, request(), Start{AccountID: "account-1", Method: "password", Address: "2001:db8::7"})
	if err != nil {
		t.Fatal(err)
	}
	c := onlyCookie(t, w)
	signedIn := f.clock.t
	if s.Method != "password" || !s.AuthenticatedAt.Equal(signedIn) || s.Address != "2001:db8::7" {
		t.Errorf("the new session: %+v", s)
	}
	f.clock.advance(10 * time.Minute)
	if s, _ = f.load(c); s.Method != "password" || !s.AuthenticatedAt.Equal(signedIn) {
		t.Errorf("activity changed the method or the time of authentication: %+v", s)
	}
	w = httptest.NewRecorder()
	if _, err := f.m.Renew(ctx, w, request(c), ""); codeOf(err) != CodeInvalid {
		t.Errorf("Renew without a method: %v", err)
	}
	if s, _ = f.load(c); s == nil || s.Method != "password" {
		t.Errorf("a refused Renew changed the session: %+v", s)
	}
	if s, err = f.m.Renew(ctx, w, request(c), "password+totp"); err != nil || s.Method != "password+totp" || !s.AuthenticatedAt.Equal(f.clock.t) {
		t.Errorf("after re-authentication: %+v, %v", s, err)
	}
	rec, _ := f.mem.AccountSessions(ctx, "account-1")
	if len(rec) != 1 || rec[0].Method != "password+totp" || !rec[0].AuthenticatedAt.Equal(f.clock.t) {
		t.Errorf("the store record: %+v", rec)
	}
}

// Wartość ciasteczka, której Start nie mógł wystawić, nie dociera do magazynu.
// REQ: SES-001
func TestMalformedCookie(t *testing.T) {
	f := setup(t, Config{})
	good := f.start("account-1").Value
	for _, v := range []string{
		"", "x", good[:42], good + "A", good[:42] + "=", good[:42] + "+", good[:42] + "/", good[:42] + " ",
		good[:20] + "\n" + good[20:42], good[:42] + "B", // B: niezerowe bity końcowe
		strings.Repeat("A", 44), strings.Repeat("é", 43), good[:41] + "==",
	} {
		before := f.store.reads.Load()
		r := httptest.NewRequest("GET", "https://app.example.org/", nil)
		r.Header.Set("Cookie", DefaultCookieName+"="+v)
		if _, err := f.m.Load(ctx, r); codeOf(err) != CodeNone {
			t.Errorf("%q: %v", v, err)
		}
		if f.store.reads.Load() != before {
			t.Errorf("%q reached the store", v)
		}
	}
	// ciasteczko o innej nazwie nie jest sesją
	if _, err := f.m.Load(ctx, request(&http.Cookie{Name: "session", Value: good})); codeOf(err) != CodeNone {
		t.Errorf("a cookie with another name: %v", err)
	}
	if _, code := f.load(&http.Cookie{Name: DefaultCookieName, Value: good}); code != "" {
		t.Errorf("the good token: %q", code)
	}
}

// failing to magazyn, który zawodzi na żądanie.
type failing struct {
	store.Sessions
	fail bool
}

var errDown = store.Fail(store.CodeFailure, "the database operation failed", errors.New("connection refused"))

func (s *failing) Session(ctx context.Context, h store.TokenHash) (store.Session, error) {
	if s.fail {
		return store.Session{}, errDown
	}
	return s.Sessions.Session(ctx, h)
}

func (s *failing) CreateSession(ctx context.Context, n store.Session) error {
	if s.fail {
		return errDown
	}
	return s.Sessions.CreateSession(ctx, n)
}

func (s *failing) DeleteSession(ctx context.Context, h store.TokenHash) error {
	if s.fail {
		return errDown
	}
	return s.Sessions.DeleteSession(ctx, h)
}

func (s *failing) DeleteAllSessions(ctx context.Context) (int, error) {
	if s.fail {
		return 0, errDown
	}
	return s.Sessions.DeleteAllSessions(ctx)
}

// Awaria magazynu daje stały kod z przyczyną, nigdy sesję: żądanie jest traktowane jak niezalogowane.
// REQ: STO-004
func TestStoreFailure(t *testing.T) {
	f := setup(t, Config{})
	c := f.start("account-1")
	down := &failing{Sessions: f.mem, fail: true}
	m, _ := New(Config{Store: down, Now: f.clock.now})
	s, err := m.Load(ctx, request(c))
	var e *Error
	if s != nil || !errors.As(err, &e) || e.Code != CodeStore || !errors.Is(err, errDown) {
		t.Errorf("Load: %+v, %v", s, err)
	}
	if strings.Contains(err.Error(), c.Value) {
		t.Error("the error holds the token")
	}
	w := httptest.NewRecorder()
	if _, err := m.Start(ctx, w, request(), Start{AccountID: "account-1", Method: "password"}); codeOf(err) != CodeStore || len(w.Result().Cookies()) != 0 {
		t.Errorf("Start: %v", err)
	}
	if _, err := m.Renew(ctx, httptest.NewRecorder(), request(c), "password"); codeOf(err) != CodeStore {
		t.Errorf("Renew: %v", err)
	}
	w = httptest.NewRecorder()
	if err := m.End(ctx, w, request(c)); codeOf(err) != CodeStore || onlyCookie(t, w).MaxAge != -1 {
		t.Errorf("End: %v", err)
	}
	if _, err := m.EndAll(ctx); codeOf(err) != CodeStore {
		t.Errorf("EndAll: %v", err)
	}
}

func TestSweep(t *testing.T) {
	f := setup(t, Config{IdleTimeout: 30 * time.Minute, AbsoluteTimeout: 2 * time.Hour})
	idle := f.start("account-1")
	f.clock.advance(10 * time.Minute)
	active := f.start("account-2")
	f.clock.advance(20*time.Minute - time.Second)
	if n, err := f.m.Sweep(ctx); n != 0 || err != nil {
		t.Errorf("Sweep before any limit: %d, %v", n, err)
	}
	f.clock.advance(time.Second) // pierwsza sesja jest dokładnie na limicie bezczynności
	if n, err := f.m.Sweep(ctx); n != 1 || err != nil {
		t.Errorf("Sweep at the limit: %d, %v", n, err)
	}
	if _, code := f.load(idle); code != CodeNone {
		t.Errorf("the swept session: %q", code)
	}
	if _, code := f.load(active); code != "" {
		t.Errorf("the active session: %q", code)
	}
}

func TestConfig(t *testing.T) {
	mem := memstore.New()
	for name, c := range map[string]Config{
		"no store":                  {},
		"a name without the prefix": {Store: mem, CookieName: "session"},
		"__Secure- prefix":          {Store: mem, CookieName: "__Secure-session"},
		"a name with a space":       {Store: mem, CookieName: "__Host-my session"},
		"a name with a semicolon":   {Store: mem, CookieName: "__Host-a;b"},
		"a negative idle limit":     {Store: mem, IdleTimeout: -time.Second},
		"a negative absolute limit": {Store: mem, AbsoluteTimeout: -time.Second},
	} {
		if _, err := New(c); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	m, err := New(Config{Store: mem})
	if err != nil {
		t.Fatal(err)
	}
	if m.name != DefaultCookieName || m.idle != DefaultIdleTimeout || m.absolute != DefaultAbsoluteTimeout || m.touch != DefaultTouchInterval || m.sameSite != http.SameSiteLaxMode {
		t.Errorf("defaults: %+v", m)
	}
	// wartości domyślne mieszczą się w zaleceniach NIST SP 800-63B-4 pkt 2.2.3 dla AAL2
	if DefaultIdleTimeout > time.Hour || DefaultAbsoluteTimeout > 24*time.Hour {
		t.Error("the default limits exceed the NIST recommendation for AAL2")
	}
}

// Token CSRF sesji: stały w ramach sesji, inny dla każdej sesji, zmienia się z tokenem sesji, nie jest tokenem
// sesji ani jego skrótem z magazynu i nie pozwala ich odtworzyć (HMAC z tokenem sesji jako kluczem).
// REQ: CSRF-003
func TestCSRFToken(t *testing.T) {
	f := setup(t, Config{})
	w := httptest.NewRecorder()
	started, err := f.m.Start(ctx, w, request(), Start{AccountID: "account-1", Method: "password"})
	if err != nil {
		t.Fatal(err)
	}
	c := onlyCookie(t, w)
	if len(started.CSRFToken) != 43 || started.CSRFToken == c.Value {
		t.Fatalf("CSRF token %q", started.CSRFToken)
	}
	loaded, _ := f.load(c)
	again, _ := f.load(c)
	if loaded.CSRFToken != started.CSRFToken || again.CSRFToken != started.CSRFToken {
		t.Error("the CSRF token changes within one session")
	}
	raw, _ := tokenEncoding.DecodeString(c.Value)
	hash := sha256.Sum256(raw)
	for name, secret := range map[string]string{"the session token": c.Value, "the stored hash": tokenEncoding.EncodeToString(hash[:])} {
		if started.CSRFToken == secret {
			t.Errorf("the CSRF token is %s", name)
		}
	}
	other, _ := f.load(f.start("account-1"))
	if other.CSRFToken == started.CSRFToken {
		t.Error("two sessions share a CSRF token")
	}
	w = httptest.NewRecorder()
	renewed, err := f.m.Renew(ctx, w, request(c), "password+totp")
	if err != nil {
		t.Fatal(err)
	}
	if renewed.CSRFToken == started.CSRFToken {
		t.Error("the CSRF token survived the change of the session token")
	}
	if s, _ := f.load(onlyCookie(t, w)); s == nil || s.CSRFToken != renewed.CSRFToken {
		t.Error("the CSRF token of the renewed session is not stable")
	}
	// token CSRF nie trafia do magazynu ani do nagłówków odpowiedzi
	rec, _ := f.mem.AccountSessions(ctx, "account-1")
	for _, n := range rec {
		if strings.Contains(n.Method+n.Address+string(n.TokenHash[:]), renewed.CSRFToken) {
			t.Error("the store holds the CSRF token")
		}
	}
	if strings.Contains(w.Header().Get("Set-Cookie"), renewed.CSRFToken) {
		t.Error("the cookie holds the CSRF token")
	}
}

// Żądanie z sesją po limicie czasu jest zgłaszane funkcji aplikacji, zanim sesja zniknie; gdy funkcja zawodzi,
// sesja zostaje do następnego żądania, ale dostępu nie daje.
// REQ: SES-012
func TestExpiredHook(t *testing.T) {
	type report struct {
		account, id, limit string
	}
	var got []report
	var down bool
	f := setup(t, Config{Expired: func(_ context.Context, s *Session, limit string) error {
		if down {
			return errors.New("the audit trail is not available")
		}
		if s.CSRFToken != "" {
			t.Error("the report carries the CSRF token")
		}
		got = append(got, report{s.AccountID, s.ID, limit})
		return nil
	}})
	c := f.start("account-1")
	s, _ := f.load(c)
	f.clock.advance(DefaultIdleTimeout)
	down = true
	if _, code := f.load(c); code != CodeStore {
		t.Fatalf("with the hook failing: %s", code)
	}
	down = false
	if _, code := f.load(c); code != CodeExpired {
		t.Fatalf("after the idle limit: %s", code)
	}
	if _, code := f.load(c); code != CodeNone {
		t.Fatalf("the expired session a second time: %s", code)
	}
	c2 := f.start("account-2")
	for i := 0; i < 25; i++ { // aktywność co 29 minut aż do limitu bezwzględnego
		f.clock.advance(29 * time.Minute)
		f.load(c2)
	}
	if len(got) != 2 || got[0] != (report{"account-1", s.ID, "idle"}) || got[1].account != "account-2" || got[1].limit != "absolute" {
		t.Errorf("reports: %+v", got)
	}
}

// Revoke kończy sesję bez odpowiedzi HTTP; sesja wędruje w kontekście żądania.
// REQ: SES-006
func TestRevokeAndContext(t *testing.T) {
	f := setup(t, Config{})
	c := f.start("account-1")
	s, _ := f.load(c)
	if FromContext(ctx) != nil || FromContext(NewContext(ctx, s)) != s {
		t.Error("the session does not travel in the context")
	}
	if err := f.m.Revoke(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, code := f.load(c); code != CodeNone {
		t.Errorf("a revoked session: %s", code)
	}
}

// Konto widzi swoje żywe sesje i kończy wybraną po identyfikatorze; cudzych sesji nie widzi i nie kończy.
// REQ: SES-007
func TestListAndEndByID(t *testing.T) {
	f := setup(t, Config{})
	first := f.start("account-1")
	f.clock.advance(time.Minute)
	second := f.start("account-1")
	other := f.start("account-2")
	s, _ := f.load(second)
	list, err := f.m.List(ctx, s)
	if err != nil || len(list) != 2 || list[1].ID != s.ID || list[0].ID == s.ID || list[0].CSRFToken != "" {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if list[0].Address != "192.0.2.7" || !list[0].AuthenticatedAt.Before(list[1].AuthenticatedAt) || list[0].ExpiresAt.IsZero() {
		t.Errorf("a listed session lacks its details: %+v", list[0])
	}
	// sesja z listy nie nadaje się do operacji na magazynie
	if err := f.m.Revoke(ctx, list[0]); err != nil {
		t.Fatal(err)
	}
	if _, code := f.load(first); code != "" {
		t.Fatalf("a listed session was usable as a loaded one: %s", code)
	}
	theirs, _ := f.load(other)
	if ok, err := f.m.EndByID(ctx, s, theirs.ID); ok || err != nil {
		t.Errorf("ended a session of another account: %v, %v", ok, err)
	}
	if ok, err := f.m.EndByID(ctx, s, list[0].ID); !ok || err != nil {
		t.Fatalf("EndByID: %v, %v", ok, err)
	}
	if _, code := f.load(first); code != CodeNone {
		t.Errorf("the ended session still works: %s", code)
	}
	if ok, _ := f.m.EndByID(ctx, s, list[0].ID); ok {
		t.Error("ended the same session twice")
	}
	// sesja po limicie bezczynności znika z listy, choć magazyn jeszcze ją ma
	third := f.start("account-1")
	f.clock.advance(20 * time.Minute)
	s, _ = f.load(second)
	f.clock.advance(15 * time.Minute)
	s, _ = f.load(second)
	if list, _ = f.m.List(ctx, s); len(list) != 1 || list[0].ID != s.ID {
		t.Errorf("an expired session is listed: %+v", list)
	}
	_ = third
}

// Limit równoległych sesji konta: domyślnie brak; po osiągnięciu kończona jest sesja o najstarszym
// uwierzytelnieniu albo logowanie jest odrzucane.
// REQ: SES-010
func TestSessionLimit(t *testing.T) {
	f := setup(t, Config{})
	for range 5 {
		f.start("account-1")
	}
	if list, _ := f.mem.AccountSessions(ctx, "account-1"); len(list) != 5 {
		t.Fatalf("without a limit: %d sessions", len(list))
	}

	f = setup(t, Config{MaxPerAccount: 2})
	a := f.start("account-1")
	f.clock.advance(time.Second)
	b := f.start("account-1")
	f.clock.advance(time.Second)
	c := f.start("account-1")
	if _, code := f.load(a); code != CodeNone {
		t.Errorf("the oldest session survived the limit: %s", code)
	}
	for _, k := range []*http.Cookie{b, c} {
		if _, code := f.load(k); code != "" {
			t.Errorf("a newer session was ended: %s", code)
		}
	}
	// ponowne logowanie w tej samej przeglądarce zastępuje jej sesję i nie kończy cudzej
	f.clock.advance(time.Second)
	c2 := f.start("account-1", c)
	if _, code := f.load(b); code != "" {
		t.Errorf("signing in again in one browser ended another session: %s", code)
	}
	if _, code := f.load(c2); code != "" {
		t.Error(code)
	}
	// limit jest na konto
	f.start("account-2")
	if _, code := f.load(b); code != "" {
		t.Error("the limit counted the sessions of another account")
	}

	f = setup(t, Config{MaxPerAccount: 1, RefuseOverLimit: true})
	a = f.start("account-1")
	w := httptest.NewRecorder()
	if s, err := f.m.Start(ctx, w, request(), Start{AccountID: "account-1", Method: "password"}); s != nil || codeOf(err) != CodeLimit || len(w.Result().Cookies()) != 0 {
		t.Fatalf("a sign-in over the limit: %v, %v", s, err)
	}
	if _, code := f.load(a); code != "" {
		t.Errorf("the refusal ended the existing session: %s", code)
	}
	// wygasła sesja nie zajmuje miejsca
	f.clock.advance(31 * time.Minute)
	f.start("account-1")
	if _, err := New(Config{Store: f.mem, MaxPerAccount: -1}); codeOf(err) != CodeInvalid {
		t.Errorf("a negative limit: %v", err)
	}
}
