package flow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
	"github.com/polestorm/goauthgo/totp"
)

// full to pełna konfiguracja: drugi składnik, reset, zdarzenia.
type full struct {
	*totpFixture
	events   []event.Event
	sent     []ResetMessage
	sinkDown bool
	stored   []store.TokenHash // skróty tokenów resetu, które dostał magazyn
}

type resets struct {
	store.Resets
	f *full
}

func (r resets) PutResetToken(ctx context.Context, t store.ResetToken) error {
	r.f.stored = append(r.f.stored, t.Hash)
	return r.Resets.PutResetToken(ctx, t)
}

func setupFull(t testing.TB, tc throttle.Config) *full {
	x := &full{}
	x.totpFixture = setupTOTP(t, tc, func(c *Config) {
		mem := c.Accounts.(accounts).Accounts.(store.Store)
		c.Resets = resets{mem, x}
		c.SendReset = func(_ context.Context, m ResetMessage) error { x.sent = append(x.sent, m); return nil }
		c.Events = func(_ context.Context, e event.Event) error {
			if x.sinkDown {
				return errors.New("the audit trail is not available")
			}
			x.events = append(x.events, e)
			return nil
		}
	})
	return x
}

func post(path string) *http.Request {
	r := httptest.NewRequest("POST", "https://app.example.org"+path, nil)
	r.RemoteAddr = "192.0.2.7:51234"
	return r
}

// codes zwraca kody zdarzeń od podanego miejsca i przesuwa znacznik.
func (x *full) codes(from *int) string {
	var out []string
	for _, e := range x.events[*from:] {
		out = append(out, string(e.Code))
	}
	*from = len(x.events)
	return strings.Join(out, " ")
}

func (x *full) loginAs(login, pw string) (*session.Session, error) {
	s, err, _ := x.login(login, pw)
	return s, err
}

const newPassword = "kq fioletowy prom 2027"

// Każda operacja zgłasza zdarzenie ze stałym kodem, czasem, kontem, odniesieniem do sesji i adresem, zanim
// zwróci wynik; gdy hak zawodzi, operacja kończy się błędem i logowania nie ma; zdarzenia nie zawierają haseł,
// kodów, tokenów ani sekretów (Part 11 §11.300(d), Aneks 11 pkt 12).
// REQ: EVT-001 EVT-002 EVT-003 EVT-004 EVT-005
func TestEvents(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	mark := 0
	x.loginAs("nobody@example.org", goodPassword)
	x.loginAs(goodLogin, "kq zielony autobus 2026")
	s, cookie, err := x.signIn("")
	if err != nil {
		t.Fatal(err)
	}
	if got := x.codes(&mark); got != "login-failed login-failed login-succeeded" {
		t.Fatalf("events of three sign-ins: %s", got)
	}
	unknown, wrong, ok := x.events[0], x.events[1], x.events[2]
	if unknown.AccountID != "" || unknown.Reason != string(CodeFailed) || unknown.Address != "192.0.2.7" || !unknown.At.Equal(x.now) {
		t.Errorf("a failed sign-in with an unknown login: %+v", unknown)
	}
	if wrong.AccountID != "account-1" || wrong.Reason != string(CodeFailed) {
		t.Errorf("a failed sign-in with a known login: %+v", wrong)
	}
	if ok.AccountID != "account-1" || ok.SessionID != s.ID || ok.Method != MethodPassword || ok.Address != "192.0.2.7" || len(s.ID) != 16 {
		t.Errorf("a successful sign-in: %+v, session %q", ok, s.ID)
	}
	if s.ID == cookie.Value || strings.Contains(cookie.Value, s.ID) {
		t.Error("the session reference of an event is the token")
	}

	// drugi składnik, kody zapasowe, zmiana hasła, reset, wylogowanie
	e, _ := x.f.EnrollTOTP(ctx, s)
	key, _ := totp.ParseURI(e.URI)
	r := post("/account/totp")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	backup, err := x.f.ConfirmTOTP(ctx, w, r, s, totp.At(key.Secret, x.now, totp.Params{}))
	if err != nil {
		t.Fatal(err)
	}
	cookie = w.Result().Cookies()[0]
	x.now = x.now.Add(30 * time.Second)
	x.signIn("")
	x.signIn(backup[0])
	if err := x.f.ChangePassword(ctx, s, goodPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	x.f.RequestReset(ctx, post("/reset"), goodLogin)
	x.f.RequestReset(ctx, post("/reset"), "nobody@example.org")
	x.f.ResetPassword(ctx, post("/reset"), strings.Repeat("A", 43), newPassword, "")
	r = post("/logout")
	r.AddCookie(cookie)
	if err := x.f.Logout(ctx, httptest.NewRecorder(), r); err != nil {
		t.Fatal(err)
	}
	want := "totp-enabled backup-codes-issued login-failed backup-code-used login-succeeded password-changed reset-requested reset-requested reset-failed logout"
	if got := x.codes(&mark); got != want {
		t.Errorf("events:\n got %s\nwant %s", got, want)
	}
	// zdarzenia zmieniające dane uwierzytelniania każą powiadomić właściciela i podają adres
	notify := map[event.Code]bool{event.TOTPEnabled: true, event.BackupCodesIssued: true, event.BackupCodeUsed: true, event.PasswordChanged: true}
	for _, ev := range x.events {
		if notify[ev.Code] && (!ev.Notify || len(ev.NotifyLogins) != 1 || ev.NotifyLogins[0] != goodLogin) {
			t.Errorf("%s does not ask to notify the owner: %+v", ev.Code, ev)
		}
		if ev.At.IsZero() {
			t.Errorf("%s has no time", ev.Code)
		}
	}
	// żadne zdarzenie nie zawiera sekretu
	secrets := []string{goodPassword, newPassword, "kq zielony autobus 2026", cookie.Value, e.Secret, x.sent[0].Token, backup[0], backup[1], s.CSRFToken}
	all := fmt.Sprintf("%+v", x.events)
	for i, secret := range secrets {
		if strings.Contains(all, secret) {
			t.Errorf("an event holds secret %d", i)
		}
	}

	// hak zawodzi: udane logowanie kończy się błędem, sesja jest wycofana, a ciasteczko skasowane
	y := setupFull(t, throttle.Config{})
	y.sinkDown = true
	r = post("/login")
	w = httptest.NewRecorder()
	s, err = y.f.Login(ctx, w, r, Credentials{Login: goodLogin, Password: goodPassword})
	if s != nil || codeOf(err) != CodeUnavailable {
		t.Fatalf("sign-in with a failing event sink: %+v, %v", s, err)
	}
	if list, _ := y.mem.AccountSessions(ctx, "account-1"); len(list) != 0 {
		t.Errorf("%d sessions exist without an event", len(list))
	}
	// przeglądarka stosuje nagłówki Set-Cookie po kolei: ostatni kasuje ciasteczko wystawione chwilę wcześniej
	if cs := w.Result().Cookies(); len(cs) == 0 || cs[len(cs)-1].MaxAge != -1 || cs[len(cs)-1].Value != "" {
		t.Errorf("the cookie was not cleared: %v", cs)
	}
	if _, err := y.loginAs(goodLogin, "kq zielony autobus 2026"); codeOf(err) != CodeUnavailable {
		t.Errorf("a failed sign-in with a failing event sink: %v", err)
	}
}

// Konto dostaje przy utworzeniu niezmienny identyfikator, oddzielony od loginu; biblioteka nie ma operacji,
// która go zmienia albo usuwa konto. Nowe konto nie ma hasła: pierwsze ustawia właściciel tokenem resetu.
// REQ: ACC-001 ACC-002 RST-005
func TestCreateAccount(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	a, err := x.f.CreateAccount(ctx, "admin-1", "anna.nowak@example.org")
	if err != nil {
		t.Fatal(err)
	}
	b, err := x.f.CreateAccount(ctx, "admin-1", "piotr.zielinski@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(a.ID) || a.ID == b.ID || a.ID == a.Login || a.State != store.StateActive || a.PasswordHash != "" {
		t.Fatalf("new accounts: %+v, %+v", a, b)
	}
	if _, err := x.f.CreateAccount(ctx, "admin-1", "anna.nowak@example.org"); codeOf(err) != CodeLoginTaken {
		t.Errorf("a taken login: %v", err)
	}
	if _, err := x.f.CreateAccount(ctx, "admin-1", ""); codeOf(err) != CodeInvalid {
		t.Errorf("an empty login: %v", err)
	}
	if _, err := x.loginAs("anna.nowak@example.org", ""); codeOf(err) != CodeFailed {
		t.Errorf("an account without a password: %v", err)
	}
	// administrator wydaje token; nie wybiera ani nie poznaje hasła
	mark := len(x.events)
	m, err := x.f.IssueReset(ctx, "admin-1", a.ID)
	if err != nil || len(m.Token) != 43 || m.Login != a.Login || !m.ExpiresAt.Equal(x.now.Add(DefaultResetTTL)) {
		t.Fatalf("IssueReset: %+v, %v", m, err)
	}
	if ev := x.events[mark]; ev.Code != event.ResetIssued || ev.Actor != "admin-1" || ev.AccountID != a.ID || !ev.Notify {
		t.Errorf("the event of IssueReset: %+v", ev)
	}
	if err := x.f.ResetPassword(ctx, post("/reset"), m.Token, newPassword, ""); err != nil {
		t.Fatal(err)
	}
	s, err := x.loginAs("anna.nowak@example.org", newPassword)
	if err != nil || s.AccountID != a.ID {
		t.Fatalf("sign-in after the first password was set: %v", err)
	}
	if err := x.f.ResetPassword(ctx, post("/reset"), m.Token, "kq inny pomysl na haslo 9", ""); codeOf(err) != CodeResetInvalid {
		t.Errorf("the administrator's token a second time: %v", err)
	}
	if _, err := x.f.IssueReset(ctx, "admin-1", "missing"); codeOf(err) != CodeAccountNotFound {
		t.Errorf("IssueReset for a missing account: %v", err)
	}
}

// Zalogować się może tylko konto aktywne; blokada i zamknięcie kończą sesje konta i unieważniają tokeny resetu;
// login konta zamkniętego pozostaje zajęty, a przekazanie go innemu kontu jest osobną operacją administratora
// ze zdarzeniem z oboma kontami (ADR 0015 QMS).
// REQ: ACC-003 ACC-005 ACC-006 SES-012
func TestAccountStates(t *testing.T) {
	x := setupFull(t, throttle.Config{Account: throttle.Policy{Free: 50, BaseDelay: time.Second, MaxDelay: time.Second, Limit: 100}})
	if _, err := x.loginAs(goodLogin, goodPassword); err != nil {
		t.Fatal(err)
	}
	m, _ := x.f.IssueReset(ctx, "admin-1", "account-1")
	for _, state := range []store.AccountState{store.StateLocked, store.StateDisabled} {
		x.loginAs(goodLogin, goodPassword)
		if err := x.f.SetAccountState(ctx, "admin-1", "account-1", state); err != nil {
			t.Fatal(err)
		}
		if list, _ := x.mem.AccountSessions(ctx, "account-1"); len(list) != 0 {
			t.Errorf("%s: %d sessions left", state, len(list))
		}
		if _, err := x.loginAs(goodLogin, goodPassword); codeOf(err) != CodeFailed {
			t.Errorf("%s: sign-in: %v", state, err)
		}
		if err := x.f.ResetPassword(ctx, post("/reset"), m.Token, newPassword, ""); codeOf(err) != CodeResetInvalid {
			t.Errorf("%s: a reset token from before: %v", state, err)
		}
		if _, err := x.f.IssueReset(ctx, "admin-1", "account-1"); codeOf(err) != CodeNotAllowed {
			t.Errorf("%s: IssueReset: %v", state, err)
		}
		if err := x.f.RequestReset(ctx, post("/reset"), goodLogin); err != nil || len(x.sent) != 0 {
			t.Errorf("%s: RequestReset sent %d messages, %v", state, len(x.sent), err)
		}
		if err := x.f.SetAccountState(ctx, "admin-1", "account-1", store.StateActive); err != nil {
			t.Fatal(err)
		}
		if _, err := x.loginAs(goodLogin, goodPassword); err != nil {
			t.Errorf("after %s was lifted: %v", state, err)
		}
	}
	last := x.events[len(x.events)-2]
	if last.Code != event.AccountStateChanged || last.Detail != "active" || last.Actor != "admin-1" || !last.Notify {
		t.Errorf("the event of a state change: %+v", last)
	}
	if err := x.f.SetAccountState(ctx, "admin-1", "account-1", "deleted"); codeOf(err) != CodeInvalid {
		t.Errorf("an undefined state: %v", err)
	}
	if err := x.f.SetAccountState(ctx, "admin-1", "missing", store.StateLocked); codeOf(err) != CodeAccountNotFound {
		t.Errorf("a missing account: %v", err)
	}

	// login konta zamkniętego: zajęty, dopóki administrator go nie przekaże
	x.f.SetAccountState(ctx, "admin-1", "account-1", store.StateDisabled)
	if _, err := x.f.CreateAccount(ctx, "admin-1", goodLogin); codeOf(err) != CodeLoginTaken {
		t.Errorf("the login of a closed account: %v", err)
	}
	heir, _ := x.f.CreateAccount(ctx, "admin-1", "temporary@example.org")
	if err := x.f.ReassignLogin(ctx, "admin-1", "account-2", heir.ID); codeOf(err) != CodeNotAllowed {
		t.Errorf("ReassignLogin from an account that is not closed: %v", err)
	}
	if err := x.f.ReassignLogin(ctx, "admin-1", "account-1", heir.ID); err != nil {
		t.Fatal(err)
	}
	ev := x.events[len(x.events)-1]
	if ev.Code != event.LoginReassigned || ev.AccountID != heir.ID || ev.OtherAccountID != "account-1" || ev.NewLogin != goodLogin || ev.Actor != "admin-1" {
		t.Errorf("the event of ReassignLogin: %+v", ev)
	}
	if a, _ := x.mem.AccountByLogin(ctx, goodLogin); a.ID != heir.ID {
		t.Errorf("the login belongs to %q", a.ID)
	}
	if a, _ := x.mem.Account(ctx, "account-1"); a.Login != "released:account-1" || a.State != store.StateDisabled {
		t.Errorf("the closed account after the reassignment: %+v", a)
	}
}

// Zmiana loginu nie zmienia identyfikatora konta, wymaga niedawnego uwierzytelnienia i zgłasza zdarzenie ze
// starym i nowym adresem.
// REQ: ACC-004
func TestChangeLogin(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	s, _ := x.loginAs(goodLogin, goodPassword)
	if err := x.f.ChangeLogin(ctx, s, "locked@example.org"); codeOf(err) != CodeLoginTaken {
		t.Errorf("a taken login: %v", err)
	}
	if err := x.f.ChangeLogin(ctx, s, "jan.nowy@example.org"); err != nil {
		t.Fatal(err)
	}
	ev := x.events[len(x.events)-1]
	if ev.Code != event.LoginChanged || ev.OldLogin != goodLogin || ev.NewLogin != "jan.nowy@example.org" || !ev.Notify ||
		fmt.Sprint(ev.NotifyLogins) != "["+goodLogin+" jan.nowy@example.org]" || ev.AccountID != "account-1" {
		t.Errorf("the event: %+v", ev)
	}
	if _, err := x.loginAs(goodLogin, goodPassword); codeOf(err) != CodeFailed {
		t.Errorf("the old login: %v", err)
	}
	if s2, err := x.loginAs("jan.nowy@example.org", goodPassword); err != nil || s2.AccountID != "account-1" {
		t.Errorf("the new login: %v", err)
	}
	x.now = x.now.Add(DefaultFreshFor + time.Second)
	if err := x.f.ChangeLogin(ctx, s, "jan.trzeci@example.org"); codeOf(err) != CodeReauth {
		t.Errorf("ChangeLogin in an old session: %v", err)
	}
}

// Zmiana hasła wymaga hasła bieżącego i nowego; nowe musi przejść politykę; zdarzenie każe powiadomić
// właściciela (ASVS V6.2.2, V6.2.3).
// REQ: PWD-010
func TestChangePassword(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	s, _ := x.loginAs(goodLogin, goodPassword)
	first := len(x.events)
	if err := x.f.ChangePassword(ctx, s, "kq zielony autobus 2026", newPassword); codeOf(err) != CodeFailed {
		t.Fatalf("a wrong current password: %v", err)
	}
	if len(x.events) != first+1 || x.events[first].Code != event.ReauthFailed || x.events[first].Reason != string(CodeFailed) ||
		x.events[first].Detail != "password-change" || x.events[first].SessionID != s.ID {
		t.Errorf("a wrong current password was not reported: %+v", x.events[first:])
	}
	if st, _ := x.limiter.Status(ctx, FactorPassword, goodLogin); st.Failures != 1 {
		t.Errorf("a wrong current password was not counted: %+v", st)
	}
	for pw, want := range map[string]password.Code{
		"kq krotkie":               password.CodeTooShort,
		goodLogin:                  password.CodeContext,
		"jan.kowalski":             password.CodeTooShort,
		"JAN.KOWALSKI@EXAMPLE.ORG": password.CodeContext,
	} {
		err := x.f.ChangePassword(ctx, s, goodPassword, pw)
		var pe *password.Error
		if !errors.As(err, &pe) || pe.Code != want {
			t.Errorf("%q: %v, want %s", pw, err, want)
		}
	}
	if _, err := x.loginAs(goodLogin, goodPassword); err != nil {
		t.Fatalf("refused changes altered the password: %v", err)
	}
	mark := len(x.events)
	if err := x.f.ChangePassword(ctx, s, goodPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	if ev := x.events[mark]; ev.Code != event.PasswordChanged || !ev.Notify || ev.SessionID != s.ID {
		t.Errorf("the event: %+v", ev)
	}
	if _, err := x.loginAs(goodLogin, goodPassword); codeOf(err) != CodeFailed {
		t.Errorf("the old password: %v", err)
	}
	if _, err := x.loginAs(goodLogin, newPassword); err != nil {
		t.Errorf("the new password: %v", err)
	}
	if a, _ := x.mem.Account(ctx, "account-1"); !a.PasswordChangedAt.Equal(x.now) || a.MustChangePassword {
		t.Errorf("the account after the change: %+v", a)
	}
	if err := x.f.ChangePassword(ctx, nil, newPassword, goodPassword); codeOf(err) != CodeReauth {
		t.Errorf("without a session: %v", err)
	}
}

// Hasło nie wygasa z czasem; konto oznaczone „wymagana zmiana hasła” nie dostaje sesji, dopóki nie zmieni hasła
// w tej samej operacji co logowanie (NIST pkt 3.1.1.2: wymuszona zmiana przy dowodzie kompromitacji).
// REQ: PWD-009
func TestRequiredPasswordChange(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	// upływ czasu niczego nie wymusza
	x.now = x.now.Add(3 * 365 * 24 * time.Hour)
	if _, err := x.loginAs(goodLogin, goodPassword); err != nil {
		t.Fatalf("sign-in three years after the password was set: %v", err)
	}
	if err := x.f.RequirePasswordChange(ctx, "admin-1", "account-1"); err != nil {
		t.Fatal(err)
	}
	if list, _ := x.mem.AccountSessions(ctx, "account-1"); len(list) != 0 {
		t.Errorf("%d sessions left after the change was required", len(list))
	}
	s, err, w := x.login(goodLogin, goodPassword)
	if s != nil || codeOf(err) != CodePasswordChange || len(w.Result().Cookies()) != 0 {
		t.Fatalf("sign-in when a change is required: %+v, %v", s, err)
	}
	if _, err := x.loginAs(goodLogin, "kq zielony autobus 2026"); codeOf(err) != CodeFailed {
		t.Errorf("a wrong password when a change is required: %v", err)
	}
	creds := Credentials{Login: goodLogin, Password: goodPassword}
	var pe *password.Error
	if _, err := x.f.ChangeRequiredPassword(ctx, httptest.NewRecorder(), post("/login"), creds, goodPassword); !errors.As(err, &pe) {
		t.Errorf("the same password again: %v", err)
	}
	if _, err := x.f.ChangeRequiredPassword(ctx, httptest.NewRecorder(), post("/login"), creds, "kq krotkie"); !errors.As(err, &pe) || pe.Code != password.CodeTooShort {
		t.Errorf("a short new password: %v", err)
	}
	if _, err := x.f.ChangeRequiredPassword(ctx, httptest.NewRecorder(), post("/login"), Credentials{Login: goodLogin, Password: "kq zielony autobus 2026"}, newPassword); codeOf(err) != CodeFailed {
		t.Errorf("a wrong current password: %v", err)
	}
	w = httptest.NewRecorder()
	s, err = x.f.ChangeRequiredPassword(ctx, w, post("/login"), creds, newPassword)
	if err != nil || s == nil || len(w.Result().Cookies()) != 1 {
		t.Fatalf("ChangeRequiredPassword: %+v, %v", s, err)
	}
	if _, err := x.loginAs(goodLogin, newPassword); err != nil {
		t.Errorf("sign-in after the change: %v", err)
	}
	if _, err := x.f.ChangeRequiredPassword(ctx, httptest.NewRecorder(), post("/login"), Credentials{Login: goodLogin, Password: newPassword}, goodPassword); codeOf(err) != CodeNotAllowed {
		t.Errorf("ChangeRequiredPassword when no change is required: %v", err)
	}
}

// Token resetu: 256 losowych bitów, w magazynie tylko skrót, jedno użycie, wygasa po 30 minutach; biblioteka
// oddaje go do wysyłki aplikacji; odpowiedź na prośbę jest taka sama dla loginu z kontem i bez; udany reset
// kończy sesje konta i unieważnia pozostałe tokeny; prośby i użycia są ograniczane (ASVS V6.4, NIST pkt 4.2).
// REQ: RST-001 RST-002 RST-004 RST-006 SES-011
func TestReset(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	x.loginAs(goodLogin, goodPassword)
	if err := x.f.RequestReset(ctx, post("/reset"), "nobody@example.org"); err != nil || len(x.sent) != 0 {
		t.Fatalf("a request for an unknown login: %v, %d messages", err, len(x.sent))
	}
	for i := 0; i < 2; i++ {
		if err := x.f.RequestReset(ctx, post("/reset"), goodLogin); err != nil {
			t.Fatal(err)
		}
	}
	if len(x.sent) != 2 || x.sent[0].Token == x.sent[1].Token {
		t.Fatalf("%d messages", len(x.sent))
	}
	m := x.sent[0]
	if len(m.Token) != 43 || m.AccountID != "account-1" || m.Login != goodLogin || !m.ExpiresAt.Equal(x.now.Add(30*time.Minute)) {
		t.Fatalf("the message: %+v", m)
	}
	raw, _ := resetEncoding.DecodeString(m.Token)
	for _, h := range x.stored {
		if string(h[:]) == string(raw) || resetEncoding.EncodeToString(h[:]) == m.Token {
			t.Fatal("the store received the token itself")
		}
	}
	get := httptest.NewRequest("GET", "https://app.example.org/reset?token="+m.Token, nil)
	if err := x.f.ResetPassword(ctx, get, m.Token, newPassword, ""); codeOf(err) != CodeMethod {
		t.Errorf("a reset with GET: %v", err)
	}
	for name, bad := range map[string]string{
		"a made-up token": strings.Repeat("A", 43), "a short token": m.Token[:42], "an empty token": "",
		"a token with a line break": m.Token[:20] + "\n" + m.Token[21:], "non-canonical last character": m.Token[:42] + "B",
	} {
		if err := x.f.ResetPassword(ctx, post("/reset"), bad, newPassword, ""); codeOf(err) != CodeResetInvalid && bad != m.Token {
			t.Errorf("%s: %v", name, err)
		}
	}
	// hasło odrzucone przez politykę nie zużywa tokenu
	var pe *password.Error
	if err := x.f.ResetPassword(ctx, post("/reset"), m.Token, "kq krotkie", ""); !errors.As(err, &pe) || pe.Code != password.CodeTooShort {
		t.Fatalf("a short password: %v", err)
	}
	mark := len(x.events)
	if err := x.f.ResetPassword(ctx, post("/reset"), m.Token, newPassword, ""); err != nil {
		t.Fatal(err)
	}
	if ev := x.events[mark]; ev.Code != event.ResetCompleted || !ev.Notify || ev.AccountID != "account-1" {
		t.Errorf("the event: %+v", ev)
	}
	if list, _ := x.mem.AccountSessions(ctx, "account-1"); len(list) != 0 {
		t.Errorf("%d sessions left after the reset", len(list))
	}
	for name, tok := range map[string]string{"the same token": m.Token, "the other token of the account": x.sent[1].Token} {
		if err := x.f.ResetPassword(ctx, post("/reset"), tok, "kq inny pomysl na haslo 9", ""); codeOf(err) != CodeResetInvalid {
			t.Errorf("%s after the reset: %v", name, err)
		}
	}
	if _, err := x.loginAs(goodLogin, goodPassword); codeOf(err) != CodeFailed {
		t.Errorf("the old password after the reset: %v", err)
	}
	if _, err := x.loginAs(goodLogin, newPassword); err != nil {
		t.Errorf("the new password after the reset: %v", err)
	}
	// token wygasa dokładnie po 30 minutach
	x.f.RequestReset(ctx, post("/reset"), goodLogin)
	late := x.sent[len(x.sent)-1].Token
	x.now = x.now.Add(30 * time.Minute)
	if err := x.f.ResetPassword(ctx, post("/reset"), late, goodPassword, ""); codeOf(err) != CodeResetInvalid {
		t.Errorf("an expired token: %v", err)
	}
	// reset zdejmuje blokadę hasła
	y := setupFull(t, throttle.Config{Account: throttle.Policy{Free: 1, BaseDelay: time.Second, MaxDelay: time.Second, Limit: 2}})
	for i := 0; i < 2; i++ {
		y.loginAs(goodLogin, "kq zielony autobus 2026")
		y.now = y.now.Add(time.Second)
	}
	if _, err := y.loginAs(goodLogin, goodPassword); codeOf(err) != CodeLocked {
		t.Fatalf("the password is not locked: %v", err)
	}
	y.f.RequestReset(ctx, post("/reset"), goodLogin)
	if err := y.f.ResetPassword(ctx, post("/reset"), y.sent[0].Token, newPassword, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := y.loginAs(goodLogin, newPassword); err != nil {
		t.Errorf("sign-in after a reset of a locked password: %v", err)
	}
	// ograniczanie próśb: po jedenastu na jeden login trzeba czekać, także dla loginu bez konta
	z := setupFull(t, throttle.Config{})
	for _, login := range []string{goodLogin, "nobody@example.org"} {
		r := func(n int) *http.Request {
			q := post("/reset")
			q.RemoteAddr = fmt.Sprintf("198.51.100.%d:4000", n)
			return q
		}
		for n := 1; n <= 11; n++ {
			if err := z.f.RequestReset(ctx, r(n), login); err != nil {
				t.Fatalf("%s, request %d: %v", login, n, err)
			}
		}
		if err := z.f.RequestReset(ctx, r(12), login); codeOf(err) != CodeWait {
			t.Errorf("%s, request 12: %v", login, err)
		}
	}
	if len(z.sent) != 11 {
		t.Errorf("%d messages sent", len(z.sent))
	}
	// aplikacja bez resetu
	plain := setupTOTP(t, throttle.Config{}, nil)
	if err := plain.f.RequestReset(ctx, post("/reset"), goodLogin); codeOf(err) != CodeInvalid {
		t.Errorf("RequestReset without a reset store: %v", err)
	}
}

// Reset hasła nie omija drugiego składnika: konto z generatorem musi podać kod jednorazowy albo zapasowy;
// brak kodu i zły kod nie zużywają tokenu.
// REQ: RST-003
func TestResetWithSecondFactor(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	secret, backup := x.enable()
	x.f.RequestReset(ctx, post("/reset"), goodLogin)
	token := x.sent[0].Token
	if err := x.f.ResetPassword(ctx, post("/reset"), token, newPassword, ""); codeOf(err) != CodeSecondFactor {
		t.Fatalf("a reset without a code: %v", err)
	}
	if err := x.f.ResetPassword(ctx, post("/reset"), token, newPassword, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"); codeOf(err) != CodeCodeFailed {
		t.Fatalf("a reset with a wrong code: %v", err)
	}
	if _, err := x.loginAs(goodLogin, newPassword); codeOf(err) != CodeFailed {
		t.Fatal("a refused reset changed the password")
	}
	if err := x.f.ResetPassword(ctx, post("/reset"), token, newPassword, x.code(secret, 0)); err != nil {
		t.Fatalf("a reset with the code: %v", err)
	}
	x.now = x.now.Add(30 * time.Second)
	if _, err := x.loginAs(goodLogin, newPassword); codeOf(err) != CodeSecondFactor {
		t.Errorf("sign-in after the reset without the code: %v", err)
	}
	s, err := x.f.Login(ctx, httptest.NewRecorder(), post("/login"), Credentials{Login: goodLogin, Password: newPassword, Code: x.code(secret, 0)})
	if err != nil || s.Method != MethodPasswordTOTP {
		t.Errorf("sign-in after the reset with the code: %v", err)
	}
	// kod zapasowy też wystarcza i jest przy tym zużywany
	x.f.RequestReset(ctx, post("/reset"), goodLogin)
	if err := x.f.ResetPassword(ctx, post("/reset"), x.sent[1].Token, "kq inny pomysl na haslo 9", backup[0]); err != nil {
		t.Fatalf("a reset with a backup code: %v", err)
	}
	if sf, _ := x.f.SecondFactorOf(ctx, "account-1"); sf.BackupCodes != BackupCodes-1 || !sf.Enabled {
		t.Errorf("after a reset with a backup code: %+v", sf)
	}
}

// Administrator zdejmuje opóźnienie i blokadę składnika; zdarzenie mówi kto i który składnik.
// REQ: THR-003
func TestUnlock(t *testing.T) {
	x := setupFull(t, throttle.Config{Account: throttle.Policy{Free: 1, BaseDelay: time.Hour, MaxDelay: time.Hour, Limit: 2}})
	for i := 0; i < 2; i++ {
		x.loginAs(goodLogin, "kq zielony autobus 2026")
		x.now = x.now.Add(time.Hour)
	}
	if _, err := x.loginAs(goodLogin, goodPassword); codeOf(err) != CodeLocked {
		t.Fatalf("not locked: %v", err)
	}
	if err := x.f.Unlock(ctx, "admin-1", "account-1", FactorPassword); err != nil {
		t.Fatal(err)
	}
	if ev := x.events[len(x.events)-1]; ev.Code != event.FactorUnlocked || ev.Actor != "admin-1" || ev.Detail != FactorPassword {
		t.Errorf("the event: %+v", ev)
	}
	if _, err := x.loginAs(goodLogin, goodPassword); err != nil {
		t.Errorf("sign-in after the unlock: %v", err)
	}
	if err := x.f.Unlock(ctx, "admin-1", "account-1", "fingerprint"); codeOf(err) != CodeInvalid {
		t.Errorf("an undefined factor: %v", err)
	}
	if err := x.f.Unlock(ctx, "admin-1", "missing", FactorTOTP); codeOf(err) != CodeAccountNotFound {
		t.Errorf("a missing account: %v", err)
	}
}
