package flow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
)

// Lifetime of reset tokens.
const (
	// DefaultResetTTL is how long a reset token works unless configured otherwise.
	DefaultResetTTL = 30 * time.Minute
	// MaxResetTTL is the longest lifetime of a reset token that can be configured.
	MaxResetTTL = 24 * time.Hour
)

func randomID() string {
	raw := make([]byte, 16)
	rand.Read(raw) // never fails: crypto/rand aborts the program when the system has no randomness
	return hex.EncodeToString(raw)
}

func (f *Flow) login(login string) string {
	if f.normalize != nil {
		return f.normalize(login)
	}
	return login
}

func (f *Flow) account(ctx context.Context, id string) (store.Account, error) {
	acc, err := f.accounts.Account(ctx, id)
	if isNotFound(err) {
		return acc, fail(CodeAccountNotFound, "there is no such account")
	}
	if err != nil {
		return acc, unavailable(err)
	}
	return acc, nil
}

func isConflict(err error) bool {
	var e *store.Error
	return errors.As(err, &e) && e.Code == store.CodeConflict
}

// CreateAccount creates an active account with the given login and no password, and returns it. The account
// gets a new identifier that never changes and is never given to another account. The owner sets the first
// password with a reset token ([Flow.IssueReset] or [Flow.RequestReset]). It fails with [CodeLoginTaken] when an
// account, open or closed, has the login. actor identifies who creates the account in the event; the
// application must check that they may.
func (f *Flow) CreateAccount(ctx context.Context, actor, login string) (store.Account, error) {
	login = f.login(login)
	if login == "" || strings.IndexByte(login, 0) >= 0 {
		return store.Account{}, fail(CodeInvalid, "an account needs a login")
	}
	acc := store.Account{ID: f.newID(), Login: login, State: store.StateActive, CreatedAt: f.now()}
	if err := f.accounts.CreateAccount(ctx, acc); err != nil {
		if isConflict(err) {
			return store.Account{}, fail(CodeLoginTaken, "another account has the login")
		}
		return store.Account{}, unavailable(err)
	}
	return acc, f.emit(ctx, event.Event{Code: event.AccountCreated, AccountID: acc.ID, Actor: actor, NewLogin: login})
}

// SetAccountState locks, unlocks or closes an account. An account that is not active cannot sign in; locking
// or closing it ends all its sessions and removes its reset tokens. A closed account keeps its login. actor
// identifies the administrator in the event.
func (f *Flow) SetAccountState(ctx context.Context, actor, accountID string, state store.AccountState) error {
	if !state.Valid() {
		return fail(CodeInvalid, "the state is not a defined one")
	}
	acc, err := f.account(ctx, accountID)
	if err != nil {
		return err
	}
	if err := f.accounts.SetAccountState(ctx, accountID, state); err != nil {
		return unavailable(err)
	}
	if state != store.StateActive {
		if _, err := f.sessions.EndAccount(ctx, accountID); err != nil {
			return unavailable(err)
		}
		if f.resets != nil {
			if _, err := f.resets.DeleteAccountResetTokens(ctx, accountID); err != nil {
				return unavailable(err)
			}
		}
	}
	return f.emit(ctx, event.Event{Code: event.AccountStateChanged, AccountID: accountID, Actor: actor, Detail: string(state), Notify: true, NotifyLogins: []string{acc.Login}})
}

// Unlock clears the counter of failed attempts of a factor of an account, which lifts its delay and its lock.
// factor is [FactorPassword], [FactorTOTP] or [FactorBackup]. actor identifies the administrator in the event.
func (f *Flow) Unlock(ctx context.Context, actor, accountID, factor string) error {
	acc, err := f.account(ctx, accountID)
	if err != nil {
		return err
	}
	subject := accountID
	switch factor {
	case FactorPassword:
		subject = acc.Login // próby hasła są liczone według loginu
	case FactorTOTP, FactorBackup:
	default:
		return fail(CodeInvalid, "the factor is not a defined one")
	}
	if err := f.limiter.Reset(ctx, factor, subject); err != nil {
		return unavailable(err)
	}
	return f.emit(ctx, event.Event{Code: event.FactorUnlocked, AccountID: accountID, Actor: actor, Detail: factor})
}

// ChangeLogin gives the account of the session a new login. The identifier of the account and everything that
// refers to it stay as they are. It needs a recent authentication ([CodeReauth]) and fails with
// [CodeLoginTaken] when another account, open or closed, has the login. The event names the old and the new
// login, and both should be told.
func (f *Flow) ChangeLogin(ctx context.Context, s *session.Session, newLogin string) error {
	if s == nil || f.now().Sub(s.AuthenticatedAt) > f.fresh {
		return fail(CodeReauth, "the operation needs a recent authentication")
	}
	if err := f.enrolled(s); err != nil {
		return err
	}
	newLogin = f.login(newLogin)
	if newLogin == "" || strings.IndexByte(newLogin, 0) >= 0 {
		return fail(CodeInvalid, "an account needs a login")
	}
	acc, err := f.account(ctx, s.AccountID)
	if err != nil {
		return err
	}
	if err := f.accounts.SetLogin(ctx, acc.ID, newLogin); err != nil {
		if isConflict(err) {
			return fail(CodeLoginTaken, "another account has the login")
		}
		return unavailable(err)
	}
	return f.emit(ctx, event.Event{
		Code: event.LoginChanged, AccountID: acc.ID, SessionID: s.ID, OldLogin: acc.Login, NewLogin: newLogin,
		Notify: true, NotifyLogins: []string{acc.Login, newLogin},
	})
}

// ReassignLogin gives the login of a closed account to another account. A closed account keeps its login
// until an administrator decides, with this operation, that the address belongs to someone else now. The closed
// account gets a placeholder login made of its identifier. It fails with [CodeNotAllowed] when the first
// account is not closed. actor identifies the administrator; the event names both accounts.
func (f *Flow) ReassignLogin(ctx context.Context, actor, closedAccountID, toAccountID string) error {
	from, err := f.account(ctx, closedAccountID)
	if err != nil {
		return err
	}
	to, err := f.account(ctx, toAccountID)
	if err != nil {
		return err
	}
	if from.State != store.StateDisabled || from.ID == to.ID {
		return fail(CodeNotAllowed, "only the login of a closed account can be given to another account")
	}
	if err := f.accounts.SetLogin(ctx, from.ID, "released:"+from.ID); err != nil {
		return unavailable(err)
	}
	if err := f.accounts.SetLogin(ctx, to.ID, from.Login); err != nil {
		f.accounts.SetLogin(ctx, from.ID, from.Login) // próba przywrócenia stanu sprzed operacji
		return unavailable(err)
	}
	return f.emit(ctx, event.Event{
		Code: event.LoginReassigned, AccountID: to.ID, OtherAccountID: from.ID, Actor: actor, OldLogin: to.Login,
		NewLogin: from.Login, Notify: true, NotifyLogins: []string{to.Login, from.Login},
	})
}

// subject opisuje konto dla polityki haseł: czy ma drugi składnik i jakich słów nie wolno użyć jako hasła.
func (f *Flow) subject(ctx context.Context, acc store.Account) password.Subject {
	sub := password.Subject{Words: []string{acc.Login}}
	if local, _, ok := strings.Cut(acc.Login, "@"); ok {
		sub.Words = append(sub.Words, local)
	}
	if f.factors != nil {
		if gen, err := f.factors.TOTP(ctx, acc.ID); err == nil && gen.Confirmed {
			sub.MultiFactor = true
		}
	}
	return sub
}

// setPassword sprawdza nowe hasło polityką, haszuje je i zapisuje.
func (f *Flow) setPassword(ctx context.Context, acc store.Account, pw string) error {
	if err := f.policy.Check(pw, f.subject(ctx, acc)); err != nil {
		return err
	}
	hash, err := f.hasher.Hash(ctx, pw)
	if err != nil {
		var pe *password.Error
		if errors.As(err, &pe) && pe.Code == password.CodeBusy {
			return fail(CodeBusy, "too many passwords are being hashed at the same time")
		}
		return err
	}
	if err := f.accounts.SetPassword(ctx, acc.ID, hash, false, f.now()); err != nil {
		return unavailable(err)
	}
	return nil
}

// ChangePassword changes the password of the account of the session. The user gives the current password,
// which is verified with the same limits as at sign-in, and the new one, which must pass the policy. It
// returns an [*Error] with [CodeFailed] when the current password is not right, [CodeWait] or [CodeLocked], or a
// [*password.Error] that says why the new password is refused. Offer the user to end their other sessions
// afterwards ([session.Manager.EndOthers]).
func (f *Flow) ChangePassword(ctx context.Context, s *session.Session, current, next string) error {
	if s == nil {
		return fail(CodeReauth, "the operation needs a session")
	}
	if err := f.enrolled(s); err != nil {
		return err
	}
	acc, err := f.account(ctx, s.AccountID)
	if err != nil {
		return err
	}
	// odmowa w otwartej sesji to próba nieuprawnionego użycia: trafia do zdarzeń tak jak nieudane ponowne
	// uwierzytelnienie
	refused := func(e *Error) error {
		ev := event.Event{Code: event.ReauthFailed, AccountID: acc.ID, SessionID: s.ID, Reason: string(e.Code), Detail: "password-change"}
		if err := f.emit(ctx, ev); err != nil {
			return err
		}
		return e
	}
	if err := f.limiter.Begin(ctx, FactorPassword, acc.Login, ""); err != nil {
		return refused(throttled(err, FactorPassword))
	}
	if acc.PasswordHash == "" || f.hasher.Verify(ctx, current, acc.PasswordHash) != nil {
		return refused(failed())
	}
	if err := f.limiter.Succeed(ctx, FactorPassword, acc.Login); err != nil {
		return unavailable(err)
	}
	if err := f.setPassword(ctx, acc, next); err != nil {
		return err
	}
	return f.emit(ctx, event.Event{Code: event.PasswordChanged, AccountID: acc.ID, SessionID: s.ID, Notify: true, NotifyLogins: []string{acc.Login}})
}

// ChangeRequiredPassword signs in a user whose password must be changed first: it checks the credentials as
// [Flow.Login] does, sets the new password, which must pass the policy, and starts the session. Use it after
// Login has answered [CodePasswordChange]. It returns the errors of Login, or a [*password.Error] that says why
// the new password is refused.
func (f *Flow) ChangeRequiredPassword(ctx context.Context, w http.ResponseWriter, r *http.Request, c Credentials, next string) (*session.Session, error) {
	if safeMethod(r) {
		return nil, fail(CodeMethod, "changing a password must not be done with a GET, HEAD or OPTIONS request")
	}
	acc, method, address, err := f.authenticate(ctx, r, c)
	if err != nil {
		return nil, err
	}
	if !acc.MustChangePassword {
		return nil, fail(CodeNotAllowed, "the password of the account does not have to be changed")
	}
	if next == c.Password {
		return nil, &password.Error{Code: password.CodeContext, Message: "the new password is the password that must be changed"}
	}
	if err := f.setPassword(ctx, acc, next); err != nil {
		return nil, err
	}
	if err := f.emit(ctx, event.Event{Code: event.PasswordChanged, AccountID: acc.ID, Address: address, Notify: true, NotifyLogins: []string{acc.Login}}); err != nil {
		return nil, err
	}
	return f.start(ctx, w, r, acc, method, address)
}

// RequirePasswordChange marks the password of an account as one that must be changed at the next sign-in, for
// example after evidence that it was disclosed. All sessions of the account are ended. actor identifies the
// administrator in the event.
func (f *Flow) RequirePasswordChange(ctx context.Context, actor, accountID string) error {
	acc, err := f.account(ctx, accountID)
	if err != nil {
		return err
	}
	if err := f.accounts.SetPassword(ctx, acc.ID, acc.PasswordHash, true, acc.PasswordChangedAt); err != nil {
		return unavailable(err)
	}
	if _, err := f.sessions.EndAccount(ctx, acc.ID); err != nil {
		return unavailable(err)
	}
	return f.emit(ctx, event.Event{Code: event.AccountStateChanged, AccountID: acc.ID, Actor: actor, Detail: "password-change-required", Notify: true, NotifyLogins: []string{acc.Login}})
}

// ResetMessage is what [Config.SendReset] delivers to the owner of an account.
type ResetMessage struct {
	// AccountID is the account.
	AccountID string
	// Login is the login of the account, usually the e-mail address to send to.
	Login string
	// Token is the reset token to put into the link. It is a secret: whoever has it can set the password.
	Token string
	// ExpiresAt is when the token stops working.
	ExpiresAt time.Time
}

var resetEncoding = base64.RawURLEncoding.Strict()

// resetLength to długość tokenu resetu: 32 bajty w Base64 URL bez dopełnienia.
const resetLength = 43

// newReset tworzy token resetu konta i zapisuje jego skrót.
func (f *Flow) newReset(ctx context.Context, acc store.Account) (ResetMessage, error) {
	raw := make([]byte, 32)
	rand.Read(raw) // never fails: crypto/rand aborts the program when the system has no randomness
	m := ResetMessage{AccountID: acc.ID, Login: acc.Login, Token: resetEncoding.EncodeToString(raw), ExpiresAt: f.now().Add(f.resetTTL)}
	if err := f.resets.PutResetToken(ctx, store.ResetToken{Hash: resetHash(raw), AccountID: acc.ID, ExpiresAt: m.ExpiresAt}); err != nil {
		return ResetMessage{}, unavailable(err)
	}
	return m, nil
}

func resetHash(raw []byte) store.TokenHash {
	return sha256.Sum256(append([]byte("goauthgo reset token v1\x00"), raw...))
}

// RequestReset handles a visitor who says they forgot the password of a login. If an active account has the
// login, a reset token is made and handed to [Config.SendReset]; otherwise nothing is sent. The answer is the
// same in both cases: nil. Show the visitor the same message whatever the login was. Requests are limited per
// login and per client address; RequestReset fails with [CodeWait] when there were too many.
func (f *Flow) RequestReset(ctx context.Context, r *http.Request, login string) error {
	if safeMethod(r) {
		return fail(CodeMethod, "asking for a reset must not be done with a GET, HEAD or OPTIONS request")
	}
	if f.resets == nil || f.sendReset == nil {
		return fail(CodeInvalid, "the application has no password reset")
	}
	login = f.login(login)
	address := f.address(r)
	if login == "" || strings.IndexByte(login, 0) >= 0 {
		return nil
	}
	for name, key := range map[string]string{"reset-request-login": login, "reset-request-address": address} {
		if key == "" || strings.IndexByte(key, 0) >= 0 {
			continue
		}
		if err := f.limiter.Count(ctx, name, key); err != nil {
			return throttled(err, "")
		}
	}
	acc, err := f.accounts.AccountByLogin(ctx, login)
	if err != nil && !isNotFound(err) {
		return unavailable(err)
	}
	known := ""
	if err == nil && acc.State == store.StateActive {
		known = acc.ID
		m, err := f.newReset(ctx, acc)
		if err != nil {
			return err
		}
		if err := f.sendReset(ctx, m); err != nil {
			return unavailable(err)
		}
	}
	return f.emit(ctx, event.Event{Code: event.ResetRequested, AccountID: known, Address: address})
}

// IssueReset makes a reset token for an account and returns it, for an administrator to hand to the owner when
// there is no e-mail, or to let a new account set its first password. The administrator starts the reset but
// neither chooses nor learns the password: the owner sets it with the token, which works once and expires. It
// fails with [CodeNotAllowed] when the account is not active. actor identifies the administrator in the event.
func (f *Flow) IssueReset(ctx context.Context, actor, accountID string) (ResetMessage, error) {
	if f.resets == nil {
		return ResetMessage{}, fail(CodeInvalid, "the application has no password reset")
	}
	acc, err := f.account(ctx, accountID)
	if err != nil {
		return ResetMessage{}, err
	}
	if acc.State != store.StateActive {
		return ResetMessage{}, fail(CodeNotAllowed, "only an active account can reset its password")
	}
	m, err := f.newReset(ctx, acc)
	if err != nil {
		return ResetMessage{}, err
	}
	return m, f.emit(ctx, event.Event{Code: event.ResetIssued, AccountID: acc.ID, Actor: actor, Notify: true, NotifyLogins: []string{acc.Login}})
}

// ResetPassword sets a new password with a reset token. The token works once and only until it expires; an
// account with a second factor must also give a one-time code or a backup code, so that a reset does not get
// around the second factor. The new password must pass the policy. After a reset all sessions of the account
// are ended, its other reset tokens stop working and the lock of its password is lifted.
//
// It returns an [*Error] with [CodeResetInvalid] when the token cannot be used, [CodeSecondFactor] or
// [CodeCodeFailed] for the code, [CodeWait] or [CodeLocked], or a [*password.Error] that says why the new
// password is refused. A refused code or password does not use the token up.
func (f *Flow) ResetPassword(ctx context.Context, r *http.Request, token, next, code string) error {
	if safeMethod(r) {
		return fail(CodeMethod, "a reset must not be done with a GET, HEAD or OPTIONS request")
	}
	if f.resets == nil {
		return fail(CodeInvalid, "the application has no password reset")
	}
	address := f.address(r)
	if strings.IndexByte(address, 0) >= 0 {
		address = ""
	}
	if address != "" {
		if err := f.limiter.Count(ctx, "reset-use-address", address); err != nil {
			return throttled(err, "")
		}
	}
	invalid := func(accountID string) error {
		e := fail(CodeResetInvalid, "the reset token is not valid")
		if err := f.emit(ctx, event.Event{Code: event.ResetFailed, AccountID: accountID, Address: address, Reason: string(e.Code)}); err != nil {
			return err
		}
		return e
	}
	if len(token) != resetLength {
		return invalid("")
	}
	raw, err := resetEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 || resetEncoding.EncodeToString(raw) != token {
		return invalid("")
	}
	h := resetHash(raw)
	rec, err := f.resets.ResetToken(ctx, h)
	if isNotFound(err) {
		return invalid("")
	}
	if err != nil {
		return unavailable(err)
	}
	if !f.now().Before(rec.ExpiresAt) {
		f.resets.TakeResetToken(ctx, h)
		return invalid(rec.AccountID)
	}
	acc, err := f.account(ctx, rec.AccountID)
	if err != nil {
		return err
	}
	if acc.State != store.StateActive {
		return invalid(acc.ID)
	}
	usedBackup := false
	if f.factors != nil {
		gen, err := f.factors.TOTP(ctx, acc.ID)
		if err != nil && !isNotFound(err) {
			return unavailable(err)
		}
		if err == nil && gen.Confirmed {
			method, err := f.secondFactor(ctx, gen, code, address)
			if err != nil {
				return err
			}
			usedBackup = method == MethodPasswordBackup
		}
	}
	if err := f.policy.Check(next, f.subject(ctx, acc)); err != nil {
		return err
	}
	// token jest zużywany dopiero teraz; z równoczesnych żądań z tym samym tokenem przechodzi jedno
	if _, err := f.resets.TakeResetToken(ctx, h); err != nil {
		if isNotFound(err) {
			return invalid(acc.ID)
		}
		return unavailable(err)
	}
	if err := f.setPassword(ctx, acc, next); err != nil {
		return err
	}
	if _, err := f.resets.DeleteAccountResetTokens(ctx, acc.ID); err != nil {
		return unavailable(err)
	}
	if _, err := f.sessions.EndAccount(ctx, acc.ID); err != nil {
		return unavailable(err)
	}
	if err := f.limiter.Reset(ctx, FactorPassword, acc.Login); err != nil {
		return unavailable(err)
	}
	if usedBackup {
		if err := f.emit(ctx, event.Event{Code: event.BackupCodeUsed, AccountID: acc.ID, Address: address, Notify: true, NotifyLogins: []string{acc.Login}}); err != nil {
			return err
		}
	}
	return f.emit(ctx, event.Event{Code: event.ResetCompleted, AccountID: acc.ID, Address: address, Notify: true, NotifyLogins: []string{acc.Login}})
}
