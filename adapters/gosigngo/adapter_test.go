package gosigngo

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/flow"
	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
	"github.com/polestorm/goauthgo/totp"
	"github.com/polestorm/gosigngo/ceremony"
	"github.com/polestorm/gosigngo/signature"
)

var ctx = context.Background()

const (
	login = "anna@example.org"
	pass  = "kq zielony tramwaj 2026"
)

type allowAll struct{}

func (allowAll) MaySign(context.Context, ceremony.Attempt) error { return nil }

type fixture struct {
	t        testing.TB
	now      time.Time
	flow     *flow.Flow
	sessions *session.Manager
	signer   *ceremony.Signer
	auth     []event.Event    // zdarzenia goauthgo
	attempts []ceremony.Event // zdarzenia gosigngo
	series   bool
}

func (x *fixture) SignatureAttempt(_ context.Context, e ceremony.Event) error {
	x.attempts = append(x.attempts, e)
	return nil
}

func setup(t testing.TB) *fixture {
	t.Helper()
	x := &fixture{t: t, now: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return x.now }
	mem := memstore.New()
	params := password.Params{Memory: 256, Time: 1, Parallelism: 1}
	hash, _ := password.Hash(pass, params)
	if err := mem.CreateAccount(ctx, store.Account{ID: "acc-0042", Login: login, PasswordHash: hash, State: store.StateActive, CreatedAt: x.now, PasswordChangedAt: x.now}); err != nil {
		t.Fatal(err)
	}
	hasher, err := password.NewHasher(password.Config{Params: params})
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := throttle.New(throttle.Config{Store: mem, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if x.sessions, err = session.New(session.Config{Store: mem, Now: clock}); err != nil {
		t.Fatal(err)
	}
	x.flow, err = flow.New(ctx, flow.Config{
		Accounts: mem, Hasher: hasher, Limiter: limiter, Sessions: x.sessions, Factors: mem, Issuer: "Example", Now: clock,
		Events: func(_ context.Context, e event.Event) error { x.auth = append(x.auth, e); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	reauth, err := New(Config{Flow: x.flow, Name: func(_ context.Context, id string) (string, error) {
		if id != "acc-0042" {
			return "", errors.New("no such person")
		}
		return "Anna Example", nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("test only"))
	x.signer = &ceremony.Signer{
		Key: ed25519.NewKeyFromSeed(seed[:]), Reauthenticator: reauth, Policy: allowAll{}, Events: x,
		Clock: clock, TimeSource: "test-clock",
		Meanings: []signature.Meaning{{Code: "approval", Text: "I approve this document"}},
		Series:   func(context.Context, ceremony.Session) bool { return x.series },
	}
	return x
}

// signIn loguje i zwraca sesję z ciasteczkiem.
func (x *fixture) signIn(code string) (*session.Session, *http.Cookie) {
	x.t.Helper()
	r := httptest.NewRequest("POST", "https://app.example.org/login", nil)
	w := httptest.NewRecorder()
	s, err := x.flow.Login(ctx, w, r, flow.Credentials{Login: login, Password: pass, Code: code})
	if err != nil {
		x.t.Fatal(err)
	}
	return s, w.Result().Cookies()[0]
}

// sign podpisuje w kontekście z sesją in jako sesja named.
func (x *fixture) sign(in, named *session.Session, pw, code string) (signature.Signature, error) {
	c := ctx
	if in != nil {
		c = session.NewContext(ctx, in)
	}
	return x.signer.Sign(c, ceremony.Request{
		Session: Session(named), AccountID: named.AccountID,
		Credentials: ceremony.Credentials{Password: ceremony.NewSecret(pw), Code: ceremony.NewSecret(code)},
		MeaningCode: "approval", Record: signature.Record{Type: "document", ID: "SOP-12", Version: "3"},
		ContentRule: "document-content/1", Content: []byte(`{"number":"SOP-12","version":3}`),
	})
}

func flowCode(err error) flow.Code {
	var e *flow.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func ceremonyCode(err error) ceremony.Code {
	var e *ceremony.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Podpis gosigngo powstaje dopiero po ponownym podaniu hasła (i kodu, gdy konto ma drugi składnik) w sesji
// żądania; podpis niesie sposób uwierzytelnienia i odniesienie do sesji; nieudane próby są zgłaszane po obu
// stronach, a po limicie sesja jest kończona (21 CFR 11.200(a)(1), 11.300(d)).
// REQ: REA-003
func TestSigning(t *testing.T) {
	x := setup(t)
	s, cookie := x.signIn("")

	if _, err := x.sign(s, s, "kq zielony autobus 2026", ""); ceremonyCode(err) != ceremony.CodeAuthenticationFailed || flowCode(err) != flow.CodeFailed {
		t.Fatalf("a wrong password: %v", err)
	}
	sig, err := x.sign(s, s, pass, "")
	if err != nil {
		t.Fatal(err)
	}
	if sig.Signer.AccountID != "acc-0042" || sig.Signer.Name != "Anna Example" || sig.Authentication != flow.MethodPassword || sig.SessionID != s.ID {
		t.Errorf("the signature: %+v", sig)
	}
	if s.ID == cookie.Value || strings.Contains(cookie.Value, s.ID) {
		t.Error("the session reference in the signature is the session token")
	}
	var codes []string
	for _, e := range x.auth {
		codes = append(codes, string(e.Code))
	}
	if got := strings.Join(codes, " "); got != "login-succeeded reauth-failed reauth-succeeded" {
		t.Errorf("goauthgo events: %s", got)
	}
	if len(x.attempts) != 2 || x.attempts[0].Outcome != ceremony.CodeAuthenticationFailed || x.attempts[1].Outcome != ceremony.OutcomeSigned || x.attempts[1].Method != flow.MethodPassword {
		t.Errorf("gosigngo events: %+v", x.attempts)
	}

	// bez sesji w kontekście i z sesją innego żądania podpisu nie ma, a próba nie obciąża licznika
	other, _ := x.signIn("")
	if _, err := x.sign(nil, s, pass, ""); !errors.Is(err, ErrSession) {
		t.Errorf("without a session in the context: %v", err)
	}
	if _, err := x.sign(other, s, pass, ""); !errors.Is(err, ErrSession) {
		t.Errorf("with another session in the context: %v", err)
	}

	// drugi składnik: wszystkie składniki przy pierwszym podpisie, jeden w serii
	e, err := x.flow.EnrollTOTP(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := totp.ParseURI(e.URI)
	r := httptest.NewRequest("POST", "https://app.example.org/account/totp", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	if _, err := x.flow.ConfirmTOTP(ctx, w, r, s, totp.At(key.Secret, x.now, totp.Params{})); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("GET", "https://app.example.org/", nil)
	r.AddCookie(w.Result().Cookies()[0])
	if s, err = x.sessions.Load(ctx, r); err != nil {
		t.Fatal(err)
	}
	x.now = x.now.Add(30 * time.Second)
	if _, err := x.sign(s, s, pass, ""); flowCode(err) != flow.CodeSecondFactor {
		t.Errorf("the password without the code: %v", err)
	}
	sig, err = x.sign(s, s, pass, totp.At(key.Secret, x.now, totp.Params{}))
	if err != nil || sig.Authentication != flow.MethodPasswordTOTP {
		t.Fatalf("the password and the code: %+v, %v", sig, err)
	}
	x.series = true
	sig, err = x.sign(s, s, pass, "")
	if err != nil || sig.Authentication != flow.MethodPassword {
		t.Errorf("a later signing of a series: %+v, %v", sig, err)
	}
	x.series = false

	// błędy nie zawierają hasła ani kodu
	_, err = x.sign(s, s, "kq sekretne haslo 1234", "987654")
	if err == nil || strings.Contains(fmt.Sprintf("%v %+v", err, err), "sekretne") || strings.Contains(err.Error(), "987654") {
		t.Errorf("the error: %v", err)
	}

	// limit: sesja kończy się po pięciu nieudanych próbach z rzędu
	fresh, freshCookie := x.signIn(totp.At(key.Secret, x.now.Add(30*time.Second), totp.Params{}))
	x.now = x.now.Add(time.Minute)
	var last error
	for i := 0; i < 5; i++ {
		_, last = x.sign(fresh, fresh, "kq zielony autobus 2026", "")
		x.now = x.now.Add(2 * time.Hour / 60) // dłużej niż opóźnienie po czwartej porażce
	}
	if flowCode(last) != flow.CodeReauthEnded {
		t.Errorf("the fifth failure: %v", last)
	}
	r = httptest.NewRequest("GET", "https://app.example.org/", nil)
	r.AddCookie(freshCookie)
	if _, err := x.sessions.Load(ctx, r); err == nil {
		t.Error("the session survived five failed signings")
	}
}

// REQ: REA-003
func TestConfig(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrConfig) {
		t.Errorf("an empty configuration: %v", err)
	}
	x := setup(t)
	s, _ := x.signIn("")
	a, _ := New(Config{Flow: x.flow, Name: func(context.Context, string) (string, error) { return "", nil }})
	_, err := a.Reauthenticate(session.NewContext(ctx, s), Session(s), ceremony.Credentials{Password: ceremony.NewSecret(pass)}, ceremony.AllComponents)
	if !errors.Is(err, ErrName) {
		t.Errorf("without a name: %v", err)
	}
	if Session(nil) != (ceremony.Session{}) {
		t.Error("Session(nil) is not empty")
	}
}
