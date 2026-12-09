package flow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/throttle"
)

// reauth woła Reauthenticate z ciasteczkiem sesji; zwraca nową sesję, jej ciasteczko (albo nil) i błąd.
func (x *full) reauth(cookie *http.Cookie, pw, code string) (*session.Session, *http.Cookie, error) {
	r := post("/reauth")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	s, err := x.f.Reauthenticate(ctx, w, r, Credentials{Password: pw, Code: code})
	// przy wycofaniu sesji odpowiedź ma dwa nagłówki; obowiązuje ostatni
	if cs := w.Result().Cookies(); len(cs) > 0 && cs[len(cs)-1].Value != "" {
		return s, cs[len(cs)-1], err
	}
	return s, nil, err
}

// alive mówi, czy ciasteczko nadal daje sesję.
func (x *full) alive(cookie *http.Cookie) bool {
	r := httptest.NewRequest("GET", "https://app.example.org/", nil)
	r.AddCookie(cookie)
	_, err := x.f.sessions.Load(ctx, r)
	return err == nil
}

// Ponowne uwierzytelnienie sprawdza w bieżącej sesji hasło oraz kod, jeśli konto ma drugi składnik; po sukcesie
// klient dostaje nowy token, stary przestaje działać, a oba limity czasu i wymóg niedawnego uwierzytelnienia
// liczą się od nowa (ASVS V7.2.4, V7.5.1; NIST SP 800-63B-4 pkt 5.2).
// REQ: REA-001 REA-005
func TestReauthenticate(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	s, cookie, err := x.signIn("")
	if err != nil {
		t.Fatal(err)
	}
	x.now = x.now.Add(20 * time.Minute)
	if err := x.f.ChangeLogin(ctx, s, "jan.nowak@example.org"); codeOf(err) != CodeReauth {
		t.Fatalf("a change of the login 20 minutes after sign-in: %v", err)
	}
	if _, c, err := x.reauth(cookie, "kq zielony autobus 2026", ""); codeOf(err) != CodeFailed || c != nil {
		t.Fatalf("a wrong password: %v, cookie %v", err, c)
	}
	if !x.alive(cookie) {
		t.Fatal("one failed re-authentication ended the session")
	}
	mark := len(x.events)
	renewed, fresh, err := x.reauth(cookie, goodPassword, "")
	if err != nil || fresh == nil {
		t.Fatalf("the right password: %v", err)
	}
	if fresh.Value == cookie.Value || x.alive(cookie) || !x.alive(fresh) {
		t.Error("the token was not replaced, or the old one still works")
	}
	if renewed.AccountID != "account-1" || renewed.Method != MethodPassword || !renewed.AuthenticatedAt.Equal(x.now) || renewed.ID == s.ID {
		t.Errorf("the renewed session: %+v", renewed)
	}
	if !renewed.ExpiresAt.Equal(x.now.Add(session.DefaultIdleTimeout)) {
		t.Errorf("the renewed session expires at %v", renewed.ExpiresAt)
	}
	if e := x.events[mark]; e.Code != event.ReauthSucceeded || e.SessionID != renewed.ID || e.Method != MethodPassword || e.Detail != "session-renewed" || e.Address != "192.0.2.7" {
		t.Errorf("the event: %+v", e)
	}
	if err := x.f.ChangeLogin(ctx, renewed, "jan.nowak@example.org"); err != nil {
		t.Errorf("a change of the login after re-authentication: %v", err)
	}
	if err := x.f.ChangeLogin(ctx, renewed, goodLogin); err != nil {
		t.Fatal(err)
	}

	// konto z drugim składnikiem: samo hasło nie wystarcza, kod działa raz, kod zapasowy też
	secret, backup := x.enable()
	s, cookie, err = x.signIn(x.code(secret, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.reauth(cookie, goodPassword, ""); codeOf(err) != CodeSecondFactor {
		t.Errorf("the password without a code: %v", err)
	}
	if _, _, err := x.reauth(cookie, goodPassword, x.code(secret, 0)); codeOf(err) != CodeCodeFailed {
		t.Errorf("the code already used to sign in: %v", err)
	}
	x.now = x.now.Add(30 * time.Second)
	renewed, cookie, err = x.reauth(cookie, goodPassword, x.code(secret, 0))
	if err != nil || renewed.Method != MethodPasswordTOTP {
		t.Fatalf("the password and a code: %v", err)
	}
	mark = len(x.events)
	renewed, cookie, err = x.reauth(cookie, goodPassword, backup[0])
	if err != nil || renewed.Method != MethodPasswordBackup {
		t.Fatalf("the password and a backup code: %v", err)
	}
	if got := x.codes(&mark); got != "backup-code-used reauth-succeeded" {
		t.Errorf("events: %s", got)
	}
	if _, _, err := x.reauth(cookie, goodPassword, backup[0]); codeOf(err) != CodeCodeFailed {
		t.Errorf("a backup code used twice: %v", err)
	}

	// bez sesji i metodą GET
	if _, _, err := x.reauth(nil, goodPassword, ""); codeOf(err) != CodeReauth {
		t.Errorf("without a session: %v", err)
	}
	r := httptest.NewRequest("GET", "https://app.example.org/reauth", nil)
	r.AddCookie(cookie)
	if _, err := x.f.Reauthenticate(ctx, httptest.NewRecorder(), r, Credentials{Password: goodPassword}); codeOf(err) != CodeMethod {
		t.Errorf("with GET: %v", err)
	}

	// gdy zdarzenia nie da się zapisać, odnowiona sesja jest wycofana
	x.now = x.now.Add(30 * time.Second)
	x.sinkDown = true
	if _, c, err := x.reauth(cookie, goodPassword, x.code(secret, 0)); codeOf(err) != CodeUnavailable || c != nil {
		t.Errorf("with the audit trail down: %v, cookie %v", err, c)
	}
}

// Potwierdzenie tożsamości przed pojedynczą czynnością (podpisem) sprawdza wszystkie składniki albo jeden,
// zwraca konto, sposób i czas, a sesji nie zmienia (21 CFR 11.200(a)(1)).
// REQ: REA-001 REA-003
func TestConfirmIdentity(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	secret, _ := x.enable()
	s, cookie, err := x.signIn(x.code(secret, 0))
	if err != nil {
		t.Fatal(err)
	}
	x.now = x.now.Add(30 * time.Second)
	mark := len(x.events)
	c, err := x.f.ConfirmIdentity(ctx, s, Credentials{Password: goodPassword, Code: x.code(secret, 0)}, AllComponents)
	if err != nil {
		t.Fatal(err)
	}
	if c.AccountID != "account-1" || c.SessionID != s.ID || c.Method != MethodPasswordTOTP || !c.At.Equal(x.now) {
		t.Errorf("the confirmation: %+v", c)
	}
	if e := x.events[mark]; e.Code != event.ReauthSucceeded || e.SessionID != s.ID || e.Method != MethodPasswordTOTP || e.Detail != "confirmed" {
		t.Errorf("the event: %+v", e)
	}
	c, err = x.f.ConfirmIdentity(ctx, s, Credentials{Password: goodPassword}, OneComponent)
	if err != nil || c.Method != MethodPassword {
		t.Errorf("one component: %+v, %v", c, err)
	}
	if _, err := x.f.ConfirmIdentity(ctx, s, Credentials{Password: goodPassword}, AllComponents); codeOf(err) != CodeSecondFactor {
		t.Errorf("all components without a code: %v", err)
	}
	if _, err := x.f.ConfirmIdentity(ctx, s, Credentials{Code: x.code(secret, 30*time.Second)}, OneComponent); codeOf(err) != CodeFailed {
		t.Errorf("one component with a code and no password: %v", err)
	}
	if _, err := x.f.ConfirmIdentity(ctx, nil, Credentials{Password: goodPassword}, AllComponents); codeOf(err) != CodeReauth {
		t.Errorf("without a session: %v", err)
	}
	if _, err := x.f.ConfirmIdentity(ctx, s, Credentials{Password: goodPassword}, Components(7)); codeOf(err) != CodeInvalid {
		t.Errorf("unknown components: %v", err)
	}
	// sesja jest ta sama: token działa, czas uwierzytelnienia się nie zmienił
	r := httptest.NewRequest("GET", "https://app.example.org/", nil)
	r.AddCookie(cookie)
	after, err := x.f.sessions.Load(ctx, r)
	if err != nil || after.ID != s.ID || !after.AuthenticatedAt.Equal(s.AuthenticatedAt) {
		t.Errorf("the session after confirmations: %+v, %v", after, err)
	}
	// konto zablokowane w trakcie sesji niczego nie potwierdzi
	x.mem.SetAccountState(ctx, "account-1", "locked")
	if _, err := x.f.ConfirmIdentity(ctx, s, Credentials{Password: goodPassword}, OneComponent); codeOf(err) != CodeFailed {
		t.Errorf("a locked account: %v", err)
	}
}

// Nieudane próby ponownego uwierzytelnienia liczy licznik sesji, osobny od liczników logowania; każda jest
// zgłoszona zdarzeniem, a próba, która dopełnia limit, kończy sesję (Part 11 §11.300(d)).
// REQ: REA-002
func TestReauthLimit(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	_, cookie, err := x.signIn("")
	if err != nil {
		t.Fatal(err)
	}
	mark := len(x.events)
	const wrong = "kq zielony autobus 2026"
	for i := 0; i < 4; i++ {
		if _, _, err := x.reauth(cookie, wrong, ""); codeOf(err) != CodeFailed {
			t.Fatalf("failure %d: %v", i+1, err)
		}
	}
	_, _, err = x.reauth(cookie, goodPassword, "")
	var fe *Error
	if !errors.As(err, &fe) || fe.Code != CodeWait || fe.Factor != FactorReauth || fe.RetryAfter != 30*time.Second {
		t.Fatalf("the fifth attempt at once: %v", err)
	}
	x.now = x.now.Add(31 * time.Second)
	_, c, err := x.reauth(cookie, wrong, "")
	if codeOf(err) != CodeReauthEnded {
		t.Fatalf("failure 5: %v", err)
	}
	if x.alive(cookie) {
		t.Error("the session survived five failed re-authentications")
	}
	if c != nil {
		t.Errorf("a cookie was set: %v", c)
	}
	if got := x.codes(&mark); got != "reauth-failed reauth-failed reauth-failed reauth-failed reauth-failed reauth-failed" {
		t.Errorf("events: %s", got)
	}
	if waited := x.events[len(x.events)-2]; waited.Reason != string(CodeWait) {
		t.Errorf("the event of the delayed attempt: %+v", waited)
	}
	last := x.events[len(x.events)-1]
	if last.Reason != string(CodeReauthEnded) || last.Detail != "session-ended" || last.AccountID != "account-1" || last.SessionID == "" {
		t.Errorf("the last event: %+v", last)
	}
	// liczniki logowania nie zostały ruszone: właściciel loguje się od razu
	if st, _ := x.limiter.Status(ctx, FactorPassword, goodLogin); st.Failures != 0 {
		t.Errorf("failed re-authentications were counted on the login: %+v", st)
	}
	s, cookie, err := x.signIn("")
	if err != nil {
		t.Fatalf("signing in after the session was ended: %v", err)
	}

	// sukces zeruje licznik sesji
	x.reauth(cookie, wrong, "")
	x.reauth(cookie, wrong, "")
	if st, _ := x.limiter.Status(ctx, FactorReauth, s.ID); st.Failures != 2 {
		t.Errorf("the counter after two failures: %+v", st)
	}
	s, cookie, err = x.reauth(cookie, goodPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := x.limiter.Status(ctx, FactorReauth, s.ID); st.Failures != 0 {
		t.Errorf("the counter after a success: %+v", st)
	}

	// to samo bez odpowiedzi HTTP, z własnym limitem
	y := setupFull(t, throttle.Config{})
	y.f.reauth = 2
	s, cookie, _ = y.signIn("")
	if _, err := y.f.ConfirmIdentity(ctx, s, Credentials{Password: wrong}, AllComponents); codeOf(err) != CodeFailed {
		t.Fatalf("failure 1: %v", err)
	}
	if _, err := y.f.ConfirmIdentity(ctx, s, Credentials{Password: wrong}, AllComponents); codeOf(err) != CodeReauthEnded {
		t.Fatalf("failure 2: %v", err)
	}
	if y.alive(cookie) {
		t.Error("the session survived the limit")
	}
	if _, err := New(ctx, Config{Accounts: y.mem, Hasher: y.hasher, Limiter: y.limiter, Sessions: y.f.sessions, ReauthAttempts: -1}); codeOf(err) != CodeInvalid {
		t.Errorf("a negative limit: %v", err)
	}
}

// Zakończenie pozostałych sesji konta wymaga niedawnego uwierzytelnienia i jest zgłaszane (ASVS V7.5.2).
// REQ: REA-004
func TestEndOtherSessions(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	s, mine, _ := x.signIn("")
	_, other, _ := x.signIn("")
	mark := len(x.events)
	n, err := x.f.EndOtherSessions(ctx, s)
	if err != nil || n != 1 {
		t.Fatalf("ended %d, %v", n, err)
	}
	if !x.alive(mine) || x.alive(other) {
		t.Error("the wrong session was ended")
	}
	if e := x.events[mark]; e.Code != event.SessionsEnded || e.SessionID != s.ID || e.AccountID != "account-1" {
		t.Errorf("the event: %+v", e)
	}
	x.now = x.now.Add(11 * time.Minute)
	if _, err := x.f.EndOtherSessions(ctx, s); codeOf(err) != CodeReauth {
		t.Errorf("11 minutes after sign-in: %v", err)
	}
	if _, err := x.f.EndOtherSessions(ctx, nil); codeOf(err) != CodeReauth {
		t.Errorf("without a session: %v", err)
	}
}

// Wygaśnięcie sesji trafia do ścieżki audytu jako zdarzenie.
// REQ: EVT-004
func TestSessionExpiredEvent(t *testing.T) {
	var got []event.Event
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	hook := SessionExpired(func(_ context.Context, e event.Event) error { got = append(got, e); return nil }, func() time.Time { return at })
	if err := hook(ctx, &session.Session{AccountID: "account-1", ID: "0123456789abcdef"}, "idle"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Code != event.SessionExpired || got[0].AccountID != "account-1" || got[0].SessionID != "0123456789abcdef" || got[0].Detail != "idle" || !got[0].At.Equal(at) {
		t.Errorf("events: %+v", got)
	}
}
