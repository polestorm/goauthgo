package throttle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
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

func retryAfter(err error) time.Duration {
	var e *Error
	if errors.As(err, &e) {
		return e.RetryAfter
	}
	return 0
}

type fixture struct {
	t   testing.TB
	l   *Limiter
	mem *memstore.Store
	now time.Time
}

func setup(t testing.TB, c Config) *fixture {
	t.Helper()
	f := &fixture{t: t, mem: memstore.New(), now: time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)}
	c.Store, c.Now = f.mem, func() time.Time { return f.now }
	l, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	f.l = l
	return f
}

// fail wykonuje jedną nieudaną próbę; zwraca kod odmowy, jeśli próba nie została dopuszczona.
func (f *fixture) fail(subject, address string) error {
	if err := f.l.Begin(ctx, "password", subject, address); err != nil {
		return err
	}
	if err := f.l.Fail(ctx, address); err != nil {
		f.t.Fatal(err)
	}
	return nil
}

// Kolejne nieudane próby na jednym koncie: po kilku darmowych rośnie opóźnienie (30 s, podwajane do godziny),
// próba w czasie opóźnienia jest odrzucana i nie jest liczona, a po 100 nieudanych składnik jest zablokowany
// (NIST SP 800-63B-4 pkt 3.2.2).
// REQ: THR-001
func TestAccountDelaysAndLock(t *testing.T) {
	f := setup(t, Config{})
	const login = "jan.kowalski@example.org"
	wantDelay := []time.Duration{0, 0, 0, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute,
		16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour}
	started := f.now
	for n := 1; n <= 99; n++ {
		if err := f.fail(login, ""); err != nil {
			t.Fatalf("attempt %d refused: %v", n, err)
		}
		delay := time.Hour
		if n <= len(wantDelay) {
			delay = wantDelay[n-1]
		}
		if delay == 0 {
			continue
		}
		// zaraz po porażce i sekundę przed końcem opóźnienia: odmowa z czasem do końca, bez liczenia
		err := f.l.Begin(ctx, "password", login, "")
		if codeOf(err) != CodeWait || retryAfter(err) != delay {
			t.Fatalf("right after failure %d: %v, retry after %v, want %v", n, err, retryAfter(err), delay)
		}
		f.now = f.now.Add(delay - time.Second)
		if err := f.l.Begin(ctx, "password", login, ""); codeOf(err) != CodeWait || retryAfter(err) != time.Second {
			t.Fatalf("a second before the delay after failure %d ends: %v", n, err)
		}
		if st, _ := f.l.Status(ctx, "password", login); st.Failures != n || st.Locked || !st.RetryAt.Equal(f.now.Add(time.Second)) {
			t.Fatalf("status after failure %d: %+v", n, st)
		}
		f.now = f.now.Add(time.Second)
	}
	if took := f.now.Sub(started); took < 3*24*time.Hour || took > 4*24*time.Hour {
		t.Errorf("99 failures took %v; the documentation says almost four days", took)
	}
	// setna próba jest ostatnią dopuszczoną; po niej składnik jest zablokowany na stałe
	if err := f.fail(login, ""); err != nil {
		t.Fatalf("attempt 100 refused: %v", err)
	}
	for _, wait := range []time.Duration{0, time.Hour, 30 * 24 * time.Hour} {
		f.now = f.now.Add(wait)
		if err := f.l.Begin(ctx, "password", login, ""); codeOf(err) != CodeLocked || retryAfter(err) != 0 {
			t.Errorf("%v after failure 100: %v", wait, err)
		}
	}
	if st, _ := f.l.Status(ctx, "password", login); st.Failures != 100 || !st.Locked {
		t.Errorf("status of a locked factor: %+v", st)
	}
	// inne konto i inny składnik tego samego konta mają własne liczniki
	if err := f.l.Begin(ctx, "password", "anna.nowak@example.org", ""); err != nil {
		t.Errorf("another account: %v", err)
	}
	if err := f.l.Begin(ctx, "totp", login, ""); err != nil {
		t.Errorf("another factor of the locked account: %v", err)
	}
}

// Blokadę zdejmuje tylko Reset (administrator, reset hasła); sprzątanie jej nie usuwa. Sam upływ czasu nie
// zeruje licznika konta.
// REQ: THR-003
func TestLockAndReset(t *testing.T) {
	f := setup(t, Config{Account: Policy{Free: 2, BaseDelay: time.Second, MaxDelay: time.Minute, Limit: 5}})
	for n := 1; n <= 5; n++ {
		if err := f.fail("login", ""); err != nil {
			t.Fatalf("attempt %d: %v", n, err)
		}
		f.now = f.now.Add(time.Minute)
	}
	if err := f.l.Begin(ctx, "password", "login", ""); codeOf(err) != CodeLocked {
		t.Fatalf("after the limit: %v", err)
	}
	f.now = f.now.Add(365 * 24 * time.Hour)
	if n, err := f.l.Sweep(ctx, time.Hour); n != 0 || err != nil {
		t.Errorf("Sweep removed a locked counter: %d, %v", n, err)
	}
	if err := f.l.Begin(ctx, "password", "login", ""); codeOf(err) != CodeLocked {
		t.Errorf("a year later: %v", err)
	}
	if err := f.l.Reset(ctx, "password", "login"); err != nil {
		t.Fatal(err)
	}
	if err := f.l.Begin(ctx, "password", "login", ""); err != nil {
		t.Errorf("after Reset: %v", err)
	}
	if st, _ := f.l.Status(ctx, "password", "login"); st.Failures != 1 || st.Locked {
		t.Errorf("status after Reset and one attempt: %+v", st)
	}
	// licznik konta bez blokady nie maleje z czasem: trzy porażki rozłożone na miesiące dają opóźnienie
	g := setup(t, Config{})
	for n := 1; n <= 4; n++ {
		if err := g.fail("login", ""); err != nil {
			t.Fatalf("attempt %d: %v", n, err)
		}
		g.now = g.now.Add(60 * 24 * time.Hour)
	}
	if st, _ := g.l.Status(ctx, "password", "login"); st.Failures != 4 {
		t.Errorf("failures spread over months: %+v", st)
	}
	// Sweep usuwa nieużywane liczniki bez blokady, ale nie krótsze niż najdłuższe opóźnienie
	if _, err := g.l.Sweep(ctx, 59*time.Minute); codeOf(err) != CodeInvalid {
		t.Errorf("Sweep shorter than the longest delay: %v", err)
	}
	if n, err := g.l.Sweep(ctx, 24*time.Hour); n != 1 || err != nil {
		t.Errorf("Sweep: %d, %v", n, err)
	}
}

// Udane uwierzytelnienie zeruje licznik użytego składnika (NIST pkt 3.2.2), a licznika adresu nie.
// REQ: THR-004
func TestSuccessResets(t *testing.T) {
	f := setup(t, Config{})
	for n := 1; n <= 3; n++ {
		if err := f.fail("login", "192.0.2.7"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.l.Begin(ctx, "password", "login", "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.l.Status(ctx, "password", "login"); st.Failures != 4 {
		t.Fatalf("the attempt in progress is counted before its outcome is known: %+v", st)
	}
	if err := f.l.Succeed(ctx, "password", "login"); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.l.Status(ctx, "password", "login"); st.Failures != 0 || !st.RetryAt.IsZero() {
		t.Errorf("after a success: %+v", st)
	}
	// po sukcesie trzy darmowe próby od nowa
	for n := 1; n <= 3; n++ {
		if err := f.fail("login", ""); err != nil {
			t.Errorf("attempt %d after a success: %v", n, err)
		}
	}
	// licznik adresu ma nadal trzy porażki sprzed sukcesu
	if c, _ := f.mem.AttemptCount(ctx, keyOf("address", "192.0.2.7")); c.Failures != 3 {
		t.Errorf("the address counter after a success: %+v", c)
	}
}

// Porażki są liczone także na adres, niezależnie od konta: jedno hasło próbowane na wielu kontach z jednego
// adresu kończy się opóźnieniem dla tego adresu, także dla kont jeszcze nieatakowanych; licznik adresu wygasa.
// REQ: THR-002
func TestAddress(t *testing.T) {
	f := setup(t, Config{})
	const attacker, office = "203.0.113.9", "192.0.2.7"
	for n := 1; n <= 10; n++ {
		if err := f.fail(fmt.Sprintf("user%d@example.org", n), attacker); err != nil {
			t.Fatalf("account %d: %v", n, err)
		}
	}
	// dziesięć darmowych porażek minęło: jedenasta daje 5 s, kolejne podwajają do 15 minut
	for i, want := range []time.Duration{0, 5 * time.Second, 10 * time.Second, 20 * time.Second} {
		if want > 0 {
			err := f.l.Begin(ctx, "password", "fresh-victim@example.org", attacker)
			if codeOf(err) != CodeWait || retryAfter(err) != want {
				t.Fatalf("step %d: %v, retry after %v, want %v", i, err, retryAfter(err), want)
			}
			if st, _ := f.l.Status(ctx, "password", "fresh-victim@example.org"); st.Failures != 0 {
				t.Fatalf("an attempt refused for its address was counted on the account: %+v", st)
			}
			f.now = f.now.Add(want)
		}
		if err := f.fail(fmt.Sprintf("more%d@example.org", i), attacker); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	// inny adres nie jest spowolniony, także dla tych samych kont
	if err := f.l.Begin(ctx, "password", "user11@example.org", office); err != nil {
		t.Errorf("another address: %v", err)
	}
	// adres nie jest blokowany na stałe: po 200 porażkach najdłuższe opóźnienie to 15 minut
	for n := 0; n < 200; n++ {
		f.now = f.now.Add(15 * time.Minute)
		if err := f.fail(fmt.Sprintf("spray%d@example.org", n), attacker); err != nil {
			t.Fatalf("spray %d: %v", n, err)
		}
	}
	if err := f.l.Begin(ctx, "password", "spray-last@example.org", attacker); codeOf(err) != CodeWait || retryAfter(err) != 15*time.Minute {
		t.Errorf("after 200 failures from one address: %v, retry after %v", err, retryAfter(err))
	}
	// po 30 minutach ciszy licznik adresu jest zapomniany
	f.now = f.now.Add(30 * time.Minute)
	if err := f.fail("after-quiet@example.org", attacker); err != nil {
		t.Errorf("after the quiet period: %v", err)
	}
	if c, _ := f.mem.AttemptCount(ctx, keyOf("address", attacker)); c.Failures != 1 {
		t.Errorf("the address counter after the quiet period: %+v", c)
	}
	// pusty adres niczego nie liczy
	if err := f.l.Fail(ctx, ""); err != nil {
		t.Error(err)
	}
}

// Równoległe żądania nie przyspieszają zgadywania: z wielu prób na to samo konto w tej samej chwili dopuszczona
// jest tyle, ile zostało darmowych, a po nich jedna na okres opóźnienia.
// REQ: THR-001
func TestParallelAttempts(t *testing.T) {
	f := setup(t, Config{})
	burst := func() (passed int, codes map[Code]int) {
		codes = map[Code]int{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for i := 0; i < 40; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := f.l.Begin(ctx, "password", "login", "")
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					passed++
				} else {
					codes[codeOf(err)]++
				}
			}()
		}
		wg.Wait()
		return passed, codes
	}
	if passed, codes := burst(); passed != 4 || codes[CodeWait] != 36 {
		// trzy darmowe i czwarta, po której zaczyna się opóźnienie
		t.Errorf("first burst: %d passed, refusals %v", passed, codes)
	}
	f.now = f.now.Add(30 * time.Second)
	if passed, codes := burst(); passed != 1 || codes[CodeWait] != 39 {
		t.Errorf("second burst: %d passed, refusals %v", passed, codes)
	}
	if st, _ := f.l.Status(ctx, "password", "login"); st.Failures != 5 {
		t.Errorf("after two bursts: %+v", st)
	}
}

// Magazyn dostaje tylko skróty: ani login, ani adres nie są w nim zapisane, a różne pary dają różne klucze
// (nazwy z bajtem zerowym, które mogłyby dać ten sam klucz co inna para, są odrzucane).
// REQ: SAFE-004
func TestKeys(t *testing.T) {
	seen := map[store.AttemptKey]string{}
	for _, c := range [][]string{
		{"account", "password", "login"}, {"account", "totp", "login"}, {"account", "password", "login2"},
		{"account", "passwordl", "ogin"}, {"account", "password", ""}, {"address", "login"}, {"address", "password", "login"},
	} {
		k := keyOf(c[0], c[1:]...)
		if prev, dup := seen[k]; dup {
			t.Errorf("%q and %q share a key", prev, strings.Join(c, "|"))
		}
		seen[k] = strings.Join(c, "|")
	}
	k := keyOf("account", "password", "jan.kowalski@example.org")
	if strings.Contains(string(k[:]), "kowalski") {
		t.Error("the key holds the login")
	}
	f := setup(t, Config{})
	for _, bad := range [][3]string{{"", "login", ""}, {"password", "", ""}, {"pass\x00word", "login", ""}, {"password", "lo\x00gin", ""}, {"password", "login", "192.0.2.7\x00x"}} {
		if err := f.l.Begin(ctx, bad[0], bad[1], bad[2]); codeOf(err) != CodeInvalid {
			t.Errorf("Begin(%q): %v", bad, err)
		}
	}
	if err := f.l.Reset(ctx, "", "login"); codeOf(err) != CodeInvalid {
		t.Errorf("Reset without a factor: %v", err)
	}
}

type down struct{ store.Attempts }

var errDown = store.Fail(store.CodeFailure, "the database operation failed", errors.New("connection refused"))

func (down) AttemptCount(context.Context, store.AttemptKey) (store.AttemptCount, error) {
	return store.AttemptCount{}, errDown
}
func (down) ResetAttempts(context.Context, store.AttemptKey) error { return errDown }
func (down) DeleteAttemptsBefore(context.Context, time.Time) (int, error) {
	return 0, errDown
}

// Awaria magazynu nie dopuszcza próby: bez licznika nie wiadomo, czy wolno próbować.
// REQ: STO-004
func TestStoreFailure(t *testing.T) {
	l, err := New(Config{Store: down{}})
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"Begin":                 l.Begin(ctx, "password", "login", ""),
		"Begin with an address": l.Begin(ctx, "password", "login", "192.0.2.7"),
		"Fail":                  l.Fail(ctx, "192.0.2.7"),
		"Succeed":               l.Succeed(ctx, "password", "login"),
	} {
		if codeOf(err) != CodeStore || !errors.Is(err, errDown) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := l.Status(ctx, "password", "login"); codeOf(err) != CodeStore {
		t.Errorf("Status: %v", err)
	}
	if _, err := l.Sweep(ctx, 24*time.Hour); codeOf(err) != CodeStore {
		t.Errorf("Sweep: %v", err)
	}
}

func TestConfig(t *testing.T) {
	mem := memstore.New()
	for name, c := range map[string]Config{
		"no store":                        {},
		"a limit above the NIST bound":    {Store: mem, Account: Policy{Free: 3, BaseDelay: time.Second, MaxDelay: time.Minute, Limit: 101}},
		"no limit on the account":         {Store: mem, Account: Policy{Free: 3, BaseDelay: time.Second, MaxDelay: time.Minute}},
		"a negative free count":           {Store: mem, Account: Policy{Free: -1, Limit: 10}},
		"a longest delay below the first": {Store: mem, Address: Policy{BaseDelay: time.Minute, MaxDelay: time.Second}},
		"a negative quiet period":         {Store: mem, Address: Policy{Free: 1, Forget: -time.Second}},
	} {
		if _, err := New(c); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := DefaultAccountPolicy()
	if p.Limit > MaxLimit || p.Delay(3) != 0 || p.Delay(4) != 30*time.Second || p.Delay(1000) != time.Hour {
		t.Errorf("default account policy: %+v", p)
	}
	if got := (&Error{Code: CodeWait, Message: "wait"}).Error(); got != "throttle: wait [throttle-wait]" {
		t.Errorf("error text: %q", got)
	}
}

func Example() {
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	limiter, err := New(Config{Store: memstore.New(), Now: func() time.Time { return now }})
	if err != nil {
		fmt.Println(err)
		return
	}
	const login, address = "jan.kowalski@example.org", "192.0.2.7"

	// Four wrong passwords in a row.
	for i := 0; i < 4; i++ {
		if err := limiter.Begin(ctx, "password", login, address); err == nil {
			limiter.Fail(ctx, address) // the password did not match
		}
	}
	// The fifth attempt has to wait.
	var e *Error
	if err := limiter.Begin(ctx, "password", login, address); errors.As(err, &e) {
		fmt.Println(e.Code, e.RetryAfter)
	}
	// Half a minute later the right password clears the counter.
	now = now.Add(30 * time.Second)
	if err := limiter.Begin(ctx, "password", login, address); err == nil {
		limiter.Succeed(ctx, "password", login)
	}
	st, _ := limiter.Status(ctx, "password", login)
	fmt.Println(st.Failures)
	// Output:
	// throttle-wait 30s
	// 0
}

// Count liczy zdarzenia, które nie powinny być częste: po darmowych rośnie czekanie, nic nie jest blokowane,
// a licznik wygasa.
// REQ: RST-006
func TestCount(t *testing.T) {
	f := setup(t, Config{})
	for n := 1; n <= 11; n++ {
		if err := f.l.Count(ctx, "reset-request", "jan.kowalski@example.org"); err != nil {
			t.Fatalf("occurrence %d: %v", n, err)
		}
	}
	if err := f.l.Count(ctx, "reset-request", "jan.kowalski@example.org"); codeOf(err) != CodeWait || retryAfter(err) != 5*time.Second {
		t.Errorf("occurrence 12: %v", err)
	}
	if err := f.l.Count(ctx, "reset-request", "anna.nowak@example.org"); err != nil {
		t.Errorf("another key: %v", err)
	}
	if err := f.l.Count(ctx, "reset-use", "jan.kowalski@example.org"); err != nil {
		t.Errorf("another name: %v", err)
	}
	f.now = f.now.Add(30 * time.Minute)
	if err := f.l.Count(ctx, "reset-request", "jan.kowalski@example.org"); err != nil {
		t.Errorf("after the quiet period: %v", err)
	}
	if err := f.l.Count(ctx, "", "x"); codeOf(err) != CodeInvalid {
		t.Errorf("no name: %v", err)
	}
}
