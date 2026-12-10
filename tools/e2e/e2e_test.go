// Pakiet e2e sprawdza aplikację demonstracyjną w prawdziwej przeglądarce (kryterium K8, ADR 0001): buduje
// i uruchamia cmd/demo, a Chrome bez okna przechodzi przez logowanie, HTMX, próbę fałszerstwa z innej witryny,
// reset hasła, zapis drugiego składnika i listę sesji. Osobny moduł, bo sterownik przeglądarki jest zależnością.
//
//	go -C tools/e2e test ./...        # wymaga Chrome albo Chromium na maszynie
package e2e

import (
	"bufio"
	"context"
	"encoding/base32"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/polestorm/goauthgo/totp"
)

const login = "demo@example.org"

// demo to uruchomiona aplikacja demonstracyjna i jej dziennik.
type demo struct {
	url string
	mu  sync.Mutex
	log []string
}

func (d *demo) lines() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.log...)
}

// find czeka na wiersz dziennika pasujący do wzorca i zwraca jego pierwszą grupę; szuka od końca.
func (d *demo) find(t *testing.T, re *regexp.Regexp) string {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		lines := d.lines()
		for i := len(lines) - 1; i >= 0; i-- {
			if m := re.FindStringSubmatch(lines[i]); m != nil {
				return m[1]
			}
		}
	}
	t.Fatalf("the log of the demo has no line matching %s", re)
	return ""
}

func startDemo(t *testing.T) *demo {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	htmx := filepath.Join(root, "testdata", "fetched", "htmx", "htmx.min.js")
	if _, err := os.Stat(htmx); err != nil {
		t.Fatalf("htmx.min.js is not fetched; run: go -C tools/fetch run . -root ../.. (%v)", err)
	}
	bin := filepath.Join(t.TempDir(), "demo")
	build := exec.Command("go", "build", "-o", bin, "./cmd/demo")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the demo: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command(bin, "-addr", addr, "-htmx", htmx)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	d := &demo{url: "http://" + addr}
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			d.mu.Lock()
			d.log = append(d.log, sc.Text())
			d.mu.Unlock()
		}
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if resp, err := http.Get(d.url + "/healthz"); err == nil {
			resp.Body.Close()
			return d
		}
		if time.Now().After(deadline) {
			t.Fatalf("the demo did not start:\n%s", strings.Join(d.lines(), "\n"))
		}
	}
}

// page to jedna karta przeglądarki.
type page struct {
	t   *testing.T
	ctx context.Context
}

func newPage(t *testing.T) *page {
	t.Helper()
	opts := chromedp.DefaultExecAllocatorOptions[:]
	if os.Getenv("CI") != "" {
		opts = append(opts, chromedp.NoSandbox) // kontener CI nie pozwala na piaskownicę Chrome
	}
	alloc, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	ctx, cancel := chromedp.NewContext(alloc)
	t.Cleanup(func() { cancel(); cancelAlloc() })
	// pierwsze Run uruchamia przeglądarkę; limit czasu wolno nakładać dopiero na kolejne wywołania
	if _, err := chromedp.Run(ctx, chromedp.Navigate("about:blank")); err != nil {
		t.Fatalf("no browser: %v (install Chrome or Chromium)", err)
	}
	return &page{t: t, ctx: ctx}
}

// try wykonuje wyrażenie JavaScript (może być obietnicą) z limitem czasu i zwraca jego wartość jako napis.
func (p *page) try(js string) (string, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	return chromedp.Run(ctx, chromedp.Evaluate[string]("Promise.resolve("+js+").then(String)", awaitPromise))
}

func (p *page) eval(js string) string {
	p.t.Helper()
	out, err := p.try(js)
	if err != nil {
		p.t.Fatalf("%s: %v", js, err)
	}
	return out
}

// until czeka, aż wyrażenie stanie się prawdziwe. Pyta w pętli, bo pytanie zadane w trakcie nawigacji kończy
// się błędem; przy przekroczeniu czasu pokazuje stronę.
func (p *page) until(what, js string) {
	p.t.Helper()
	var last error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		out, err := p.try("Boolean(" + js + ")")
		if last = err; err == nil && out == "true" {
			return
		}
	}
	where, _ := p.try("location.href")
	text, _ := p.try("document.body.innerText")
	p.t.Fatalf("%s: not reached (%v)\nat %s:\n%s", what, last, where, text)
}

func (p *page) click(selector string) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	if _, err := chromedp.Run(ctx, chromedp.Click(selector)); err != nil {
		p.t.Fatalf("click %s: %v", selector, err)
	}
}

// submit wypełnia pola formularza o podanej akcji i wysyła go tak, jak robi to użytkownik.
func (p *page) submit(action string, fields ...string) {
	p.t.Helper()
	js := fmt.Sprintf("(() => { const f = document.querySelector('form[action=%q]');", action)
	for i := 0; i+1 < len(fields); i += 2 {
		js += fmt.Sprintf(" f.querySelector('[name=%q]').value = %q;", fields[i], fields[i+1])
	}
	// nowa strona nie ma znacznika, więc jego brak oznacza, że odpowiedź już jest
	js += " document.body.dataset.gone = '1'; f.requestSubmit(); return 'sent' })()"
	p.eval(js)
	p.until("the answer to "+action, "document.readyState === 'complete' && !document.body.dataset.gone")
}

func (p *page) open(url string) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
	defer cancel()
	if _, err := chromedp.Run(ctx, chromedp.Navigate(url)); err != nil {
		p.t.Fatalf("open %s: %v", url, err)
	}
}

func (p *page) path() string { return p.eval("location.pathname") }
func (p *page) text() string { return p.eval("document.body.innerText") }
func (p *page) alert() string {
	return p.eval("document.querySelector('[role=alert]')?.textContent ?? ''")
}

func code(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("the secret on the page is not Base32: %v", err)
	}
	return totp.At(raw, at, totp.Params{})
}

// TestDemoInBrowser to przebieg K8 w przeglądarce: to, czego testy HTTP cmd/demo nie widzą (JavaScript, HTMX,
// zachowanie ciasteczek i nagłówków prawdziwej przeglądarki).
func TestDemoInBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	d := startDemo(t)
	pw := d.find(t, regexp.MustCompile(`with the password (\S+)`))
	p := newPage(t)

	// strona konta bez sesji prowadzi do logowania; złe hasło daje komunikat i nie daje sesji
	p.open(d.url + "/account")
	if got := p.path(); got != "/login" {
		t.Fatalf("the account page without a session: %s", got)
	}
	p.submit("/login", "login", login, "password", "definitely not the password")
	if a := p.alert(); !strings.Contains(a, "not right") || p.path() != "/login" {
		t.Fatalf("a wrong password: %q at %s", a, p.path())
	}
	p.submit("/login", "login", login, "password", pw)
	if got := p.path(); got != "/account" {
		t.Fatalf("after sign-in: %s\n%s", got, p.text())
	}
	// ciasteczko sesji jest niewidoczne dla skryptów (HttpOnly)
	if c := p.eval("document.cookie"); strings.Contains(c, "session") {
		t.Errorf("a script can read the session cookie: %q", c)
	}

	// HTMX: przycisk wysyła POST z tokenem CSRF z atrybutu hx-headers i podmienia fragment strony
	p.click(`button[hx-post="/account/ping"]`)
	p.until("the HTMX answer", `document.querySelector('#pong').textContent.startsWith('answer 1 ')`)
	// to samo żądanie bez tokenu, wysłane skryptem z tej samej witryny, jest odrzucone
	if got := p.eval(`fetch('/account/ping', {method: 'POST'}).then(r => r.status)`); got != "403" {
		t.Errorf("a POST without the CSRF token: %s", got)
	}

	// witryna napastnika: formularz wysyłany automatycznie z innej witryny do aplikacji
	hit := make(chan string, 4)
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/done" {
			hit <- r.URL.Query().Get("s")
			return
		}
		fmt.Fprintf(w, `<!doctype html><body><form id="f" method="post" action="%s/account/ping"></form>
<script>
fetch(%q, {method: 'POST', mode: 'no-cors', credentials: 'include'}).finally(() => document.getElementById('f').submit());
</script></body>`, d.url, d.url+"/account/ping")
	}))
	defer evil.Close()
	// httptest słucha na 127.0.0.1; adres „localhost” jest dla przeglądarki inną witryną niż 127.0.0.1 aplikacji
	p.open(strings.Replace(evil.URL, "127.0.0.1", "localhost", 1) + "/")
	p.until("the forged form to arrive at the application", fmt.Sprintf("location.href.startsWith(%q)", d.url))
	if body := p.text(); !strings.Contains(body, "Forbidden") && !strings.Contains(body, "Unauthorized") {
		t.Errorf("the forged form was not refused: %q", body)
	}
	// licznik operacji nie drgnął: następne prawdziwe kliknięcie dostaje numer 2
	p.open(d.url + "/account")
	p.click(`button[hx-post="/account/ping"]`)
	p.until("the HTMX answer after the forgery", `document.querySelector('#pong').textContent.startsWith('answer ')`)
	if got := p.eval(`document.querySelector('#pong').textContent`); !strings.HasPrefix(got, "answer 2 ") {
		t.Errorf("the forged requests changed state: %q", got)
	}

	// reset hasła: prośba, odnośnik z dziennika demo, nowe hasło; stara sesja przestaje działać
	const next = "nowe haslo z przegladarki 2026"
	other := newPage(t)
	other.open(d.url + "/reset")
	other.submit("/reset/request", "login", login)
	if s := other.text(); !strings.Contains(s, "on its way") {
		t.Fatalf("the answer to a reset request: %q", s)
	}
	link := d.find(t, regexp.MustCompile(`open (/reset/new\?token=\S+)`))
	other.open(d.url + link)
	other.submit("/reset", "next", "short")
	if a := other.alert(); !strings.Contains(a, "not accepted") {
		t.Errorf("a short new password: %q", a)
	}
	other.submit("/reset", "next", next)
	if s := other.text(); !strings.Contains(s, "The password is changed") {
		t.Fatalf("the reset: %q", s)
	}
	p.open(d.url + "/account")
	if got := p.path(); got != "/login" {
		t.Errorf("the session from before the reset still works: %s", got)
	}
	p.submit("/login", "login", login, "password", pw)
	if p.path() != "/login" || !strings.Contains(p.alert(), "not right") {
		t.Errorf("the old password after the reset: %s", p.path())
	}
	p.submit("/login", "login", login, "password", next)
	if got := p.path(); got != "/account" {
		t.Fatalf("sign-in with the new password: %s", got)
	}

	// drugi składnik: zapis generatora, potwierdzenie kodem, dziesięć kodów zapasowych
	p.submit("/account/totp/enroll")
	secret := p.eval(`document.querySelector('#secret').textContent`)
	if uri := p.eval(`document.querySelector('#otpauth').textContent`); !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, secret) {
		t.Fatalf("the enrolment page: %q", uri)
	}
	now := time.Now()
	p.submit("/account/totp/confirm", "code", code(t, secret, now))
	if n := p.eval(`document.querySelectorAll('li code').length`); n != "10" {
		t.Fatalf("backup codes shown: %s\n%s", n, p.text())
	}
	backup := p.eval(`document.querySelector('li code').textContent`)

	// dwie sesje konta: druga przeglądarka loguje się hasłem i kodem zapasowym, pierwsza ją widzi i kończy
	other.open(d.url + "/login")
	other.submit("/login", "login", login, "password", next)
	if a := other.alert(); !strings.Contains(a, "second factor") || other.path() != "/login" {
		t.Fatalf("the password alone with a second factor: %q at %s", a, other.path())
	}
	// kod użyty do potwierdzenia jest zużyty: ten sam kod nie loguje
	other.submit("/login", "login", login, "password", next, "code", code(t, secret, now))
	if a := other.alert(); other.path() != "/login" || !strings.Contains(a, "not right or was already used") {
		t.Errorf("a used one-time code: %q at %s", a, other.path())
	}
	other.submit("/login", "login", login, "password", next, "code", backup)
	if got := other.path(); got != "/account" {
		t.Fatalf("sign-in with a backup code: %s\n%s", got, other.text())
	}
	p.open(d.url + "/account")
	if n := p.eval(`(document.body.innerText.match(/signed in at/g) || []).length`); n != "2" {
		t.Fatalf("sessions listed: %s\n%s", n, p.text())
	}
	p.submit("/account/sessions/end")
	other.open(d.url + "/account")
	if got := other.path(); got != "/login" {
		t.Errorf("the ended session still works: %s", got)
	}

	// wylogowanie: strona konta znów prowadzi do logowania, a przycisk „wstecz” nie pokazuje jej z pamięci
	p.open(d.url + "/account")
	p.submit("/logout")
	if got := p.path(); got != "/" {
		t.Errorf("after sign-out: %s", got)
	}
	p.open(d.url + "/account")
	if got := p.path(); got != "/login" {
		t.Errorf("the account page after sign-out: %s", got)
	}
	select {
	case s := <-hit:
		t.Logf("the page of the attacker reported %q", s)
	default:
	}
}

func awaitPromise(p *runtime.EvaluateParams) { p.AwaitPromise = new(true) }
