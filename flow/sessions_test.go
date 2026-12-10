package flow

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
	"github.com/polestorm/goauthgo/totp"
)

// Konto widzi swoje sesje i kończy wybraną po niedawnym uwierzytelnieniu; zakończenie trafia do zdarzeń
// (ASVS V7.5.2).
// REQ: SES-007
func TestSessionsOfAccount(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	_, other, _ := x.signIn("")
	x.now = x.now.Add(time.Minute)
	s, mine, _ := x.signIn("")
	list, err := x.f.Sessions(ctx, s)
	if err != nil || len(list) != 2 || list[1].ID != s.ID || list[0].Address != "192.0.2.7" || list[0].AuthenticatedAt.IsZero() {
		t.Fatalf("sessions: %+v, %v", list, err)
	}
	if _, err := x.f.EndSession(ctx, s, s.ID); codeOf(err) != CodeInvalid {
		t.Errorf("ending the own session: %v", err)
	}
	mark := len(x.events)
	if ok, err := x.f.EndSession(ctx, s, list[0].ID); !ok || err != nil {
		t.Fatalf("EndSession: %v, %v", ok, err)
	}
	if !x.alive(mine) || x.alive(other) {
		t.Error("the wrong session was ended")
	}
	if e := x.events[mark]; e.Code != event.SessionsEnded || e.SessionID != s.ID || e.Detail != "one" {
		t.Errorf("the event: %+v", e)
	}
	if ok, err := x.f.EndSession(ctx, s, list[0].ID); ok || err != nil || len(x.events) != mark+1 {
		t.Errorf("ending a session that is gone: %v, %v", ok, err)
	}
	x.now = x.now.Add(11 * time.Minute)
	if _, err := x.f.EndSession(ctx, s, "x"); codeOf(err) != CodeReauth {
		t.Errorf("11 minutes after sign-in: %v", err)
	}
	if _, err := x.f.Sessions(ctx, nil); codeOf(err) != CodeReauth {
		t.Errorf("without a session: %v", err)
	}
}

// Limit sesji konta z odmową daje przy logowaniu stały kod, bez sesji i bez zdarzenia udanego logowania.
// REQ: SES-010
func TestSessionLimitAtSignIn(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	var err error
	x.f.sessions, err = session.New(session.Config{Store: x.mem, Now: func() time.Time { return x.now }, MaxPerAccount: 1, RefuseOverLimit: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.signIn(""); err != nil {
		t.Fatal(err)
	}
	mark := len(x.events)
	if _, _, err := x.signIn(""); codeOf(err) != CodeSessionLimit {
		t.Fatalf("a sign-in over the limit: %v", err)
	}
	for _, e := range x.events[mark:] {
		if e.Code == event.LoginSucceeded {
			t.Error("a refused sign-in was reported as a success")
		}
	}
}

// Polityka „drugi składnik wymagany”: konto bez generatora loguje się hasłem, ale jego sesja może tylko zapisać
// generator (i wylogować się); po potwierdzeniu generatora sesja jest pełna, a właściciel nie może go wyłączyć.
// REQ: MFA-010
func TestSecondFactorRequired(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	x.f.second = true
	s, cookie, err := x.signIn("")
	if err != nil || !x.f.EnrollmentRequired(s) {
		t.Fatalf("sign-in without a generator: %v, restricted %v", err, x.f.EnrollmentRequired(s))
	}
	refused := map[string]error{}
	refused["ChangePassword"] = x.f.ChangePassword(ctx, s, goodPassword, "nowe haslo do konta 2026 x")
	refused["ChangeLogin"] = x.f.ChangeLogin(ctx, s, "inny@example.org")
	_, refused["ConfirmIdentity"] = x.f.ConfirmIdentity(ctx, s, Credentials{Password: goodPassword}, AllComponents)
	_, refused["EndOtherSessions"] = x.f.EndOtherSessions(ctx, s)
	_, refused["EndSession"] = x.f.EndSession(ctx, s, "x")
	_, refused["Sessions"] = x.f.Sessions(ctx, s)
	for name, err := range refused {
		if codeOf(err) != CodeEnrollRequired {
			t.Errorf("%s in a restricted session: %v", name, err)
		}
	}
	if acc, _ := x.mem.Account(ctx, "account-1"); acc.Login != goodLogin {
		t.Error("a restricted session changed the login")
	}
	// ponowne uwierzytelnienie jest dozwolone (zapis generatora wymaga świeżej sesji) i nie zdejmuje ograniczenia
	s, cookie, err = x.reauth(cookie, goodPassword, "")
	if err != nil || !x.f.EnrollmentRequired(s) {
		t.Fatalf("re-authentication: %v", err)
	}
	e, err := x.f.EnrollTOTP(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := totp.ParseURI(e.URI)
	r := post("/account/totp")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	if _, err := x.f.ConfirmTOTP(ctx, w, r, s, totp.At(key.Secret, x.now, totp.Params{})); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("GET", "https://app.example.org/", nil)
	r.AddCookie(w.Result().Cookies()[0])
	s, err = x.f.sessions.Load(ctx, r)
	if err != nil || x.f.EnrollmentRequired(s) {
		t.Fatalf("after enrolment: %v, restricted %v", err, x.f.EnrollmentRequired(s))
	}
	if _, err := x.f.Sessions(ctx, s); err != nil {
		t.Errorf("a full session: %v", err)
	}
	if err := x.f.DisableTOTP(ctx, s); codeOf(err) != CodeNotAllowed {
		t.Errorf("the owner removed a required generator: %v", err)
	}
	if gen, err := x.mem.TOTP(ctx, "account-1"); err != nil || !gen.Confirmed {
		t.Errorf("the generator is gone: %v", err)
	}
	// bez polityki sesja hasłem nie jest ograniczona
	x.f.second = false
	if x.f.EnrollmentRequired(&session.Session{Method: MethodPassword}) || x.f.EnrollmentRequired(nil) {
		t.Error("a session is restricted without the policy")
	}
	var mem store.Store = x.mem
	sessions, _ := session.New(session.Config{Store: mem})
	if _, err := New(ctx, Config{Accounts: mem, Hasher: x.hasher, Limiter: x.limiter, Sessions: sessions, RequireSecondFactor: true}); codeOf(err) != CodeInvalid {
		t.Errorf("the policy without a store for second factors: %v", err)
	}
}
