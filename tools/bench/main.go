// Command bench mierzy kryterium K7 (ADR 0001): czas i pamięć Argon2id dla kandydatów na parametry domyślne
// (PWD-012) oraz czas obsługi żądania z ważną sesją bez czasu magazynu (SES-013). Wynik idzie na standardowe
// wyjście; zapisujemy go w docs/results/ z datą i nazwą maszyny.
//
//	go -C tools/bench run . > docs/results/bench-<data>-<maszyna>.txt
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/httpauth"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
)

// sessionBudget to granica z SES-013.
const sessionBudget = 50 * time.Microsecond

// candidate to zestaw parametrów Argon2id do pomiaru.
type candidate struct {
	name   string
	params password.Params
}

var candidates = []candidate{
	{"OWASP minimum (19 MiB, t=2, p=1)", password.Params{Memory: 19 * 1024, Time: 2, Parallelism: 1}},
	{"OWASP (46 MiB, t=1, p=1)", password.Params{Memory: 46 * 1024, Time: 1, Parallelism: 1}},
	{"RFC 9106 second option, the default (64 MiB, t=3, p=4)", password.DefaultParams()},
	{"64 MiB, t=3, p=1", password.Params{Memory: 64 * 1024, Time: 3, Parallelism: 1}},
	{"128 MiB, t=3, p=4", password.Params{Memory: 128 * 1024, Time: 3, Parallelism: 4}},
}

// measure haszuje n razy i zwraca posortowane czasy oraz największy przyrost pamięci pobranej od systemu.
func measure(p password.Params, n int) ([]time.Duration, uint64) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	times := make([]time.Duration, n)
	for i := range times {
		start := time.Now()
		if _, err := password.Hash("a password that is used only to measure", p); err != nil {
			panic(err)
		}
		times[i] = time.Since(start)
	}
	runtime.ReadMemStats(&after)
	slices.Sort(times)
	return times, (after.TotalAlloc - before.TotalAlloc) / uint64(n)
}

// concurrent mierzy czas jednego haszowania, gdy k haszowań biegnie naraz.
func concurrent(p password.Params, k int) time.Duration {
	var wg sync.WaitGroup
	start := time.Now()
	for range k {
		wg.Add(1)
		go func() {
			defer wg.Done()
			password.Hash("a password that is used only to measure", p)
		}()
	}
	wg.Wait()
	return time.Since(start)
}

// fixed to magazyn sesji bez kosztu: zawsze ta sama sesja, żadnych zapisów. Mierzymy bibliotekę, nie magazyn.
type fixed struct {
	store.Sessions
	rec store.Session
}

func (f *fixed) CreateSession(_ context.Context, s store.Session) error { f.rec = s; return nil }
func (f *fixed) Session(_ context.Context, h store.TokenHash) (store.Session, error) {
	if h != f.rec.TokenHash {
		return store.Session{}, store.Fail(store.CodeNotFound, "no such session", nil)
	}
	return f.rec, nil
}
func (f *fixed) TouchSession(context.Context, store.TokenHash, time.Time) error { return nil }

// sessionBench zwraca czas obsługi żądania GET strony chronionej i żądania POST z tokenem CSRF w nagłówku.
func sessionBench() (get, post time.Duration, err error) {
	st := &fixed{}
	sessions, err := session.New(session.Config{Store: st})
	if err != nil {
		return 0, 0, err
	}
	auth, err := httpauth.New(httpauth.Config{Sessions: sessions})
	if err != nil {
		return 0, 0, err
	}
	w := httptest.NewRecorder()
	s, err := sessions.Start(context.Background(), w, httptest.NewRequest("POST", "https://app.example.org/login", nil), session.Start{AccountID: "a", Method: "password"})
	if err != nil {
		return 0, 0, err
	}
	cookie := w.Result().Cookies()[0]
	h := auth.Handler(auth.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpauth.Session(r) == nil {
			panic("no session")
		}
	})))
	run := func(method string) (time.Duration, error) {
		r := httptest.NewRequest(method, "https://app.example.org/account", nil)
		r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-CSRF-Token", s.CSRFToken)
		probe := httptest.NewRecorder()
		h.ServeHTTP(probe, r)
		if probe.Code != http.StatusOK {
			return 0, fmt.Errorf("%s with a valid session answered %d", method, probe.Code)
		}
		res := testing.Benchmark(func(b *testing.B) {
			rec := discard{}
			for b.Loop() {
				h.ServeHTTP(rec, r)
			}
		})
		return time.Duration(res.NsPerOp()), nil
	}
	if get, err = run("GET"); err != nil {
		return 0, 0, err
	}
	post, err = run("POST")
	return get, post, err
}

// discard to odbiorca odpowiedzi, który nic nie zapisuje.
type discard struct{}

func (discard) Header() http.Header         { return http.Header{} }
func (discard) Write(b []byte) (int, error) { return len(b), nil }
func (discard) WriteHeader(int)             {}

func main() {
	n := flag.Int("n", 15, "hashes per candidate")
	host := flag.String("host", "", "description of the machine for the report")
	flag.Parse()
	if *host == "" {
		*host, _ = os.Hostname()
	}
	fmt.Printf("date %s, %s, %s/%s, %d CPUs, host %s\n\n", time.Now().Format("2006-01-02"), runtime.Version(),
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), *host)
	fmt.Printf("Argon2id, %d hashes per candidate, one at a time; then %d at once (wall time for all)\n", *n, runtime.NumCPU())
	fmt.Printf("%-56s %10s %10s %10s %12s %12s\n", "parameters", "median", "min", "max", "alloc/hash", "all CPUs")
	for _, c := range candidates {
		times, alloc := measure(c.params, *n)
		fmt.Printf("%-56s %10s %10s %10s %9d MiB %12s\n", c.name, round(times[len(times)/2]), round(times[0]),
			round(times[len(times)-1]), alloc>>20, round(concurrent(c.params, runtime.NumCPU())))
	}
	get, post, err := sessionBench()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("\nrequest with a valid session, store answering at no cost (limit %s)\n", sessionBudget)
	failed := false
	for _, r := range []struct {
		name string
		d    time.Duration
	}{{"GET of a protected page", get}, {"POST with the CSRF token in the header", post}} {
		verdict := "ok"
		if r.d >= sessionBudget {
			verdict, failed = "TOO SLOW", true
		}
		fmt.Printf("%-56s %10s %s\n", r.name, r.d, verdict)
	}
	if failed {
		os.Exit(1)
	}
}

func round(d time.Duration) string {
	return strings.TrimSuffix(d.Round(100*time.Microsecond).String(), "0s")
}
