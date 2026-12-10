package flow

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
)

// DefaultReauthAttempts is how many failed re-authentications in a row end a session.
const DefaultReauthAttempts = 5

// Components says how much a confirmation of identity must check.
type Components int

const (
	// AllComponents: the password and, when the account has a second factor, a one-time code or a backup code.
	AllComponents Components = iota
	// OneComponent: the password alone, also for an account with a second factor. It is for the later
	// signings of an uninterrupted series, where 21 CFR 11.200(a)(1)(i) asks for one component.
	OneComponent
)

// Confirmation is the result of a successful [Flow.ConfirmIdentity].
type Confirmation struct {
	// AccountID is the account whose credentials were checked.
	AccountID string
	// SessionID is the session in which they were checked ([session.Session.ID]).
	SessionID string
	// Method says what was checked: [MethodPassword], [MethodPasswordTOTP] or [MethodPasswordBackup].
	Method string
	// At is when, by the clock of the Flow.
	At time.Time
}

// reauthFailed zgłasza nieudane ponowne uwierzytelnienie; gdy licznik sesji doszedł do granicy, kończy sesję
// i zamienia błąd na CodeReauthEnded. w może być nil (operacja bez odpowiedzi HTTP).
func (f *Flow) reauthFailed(ctx context.Context, w http.ResponseWriter, s *session.Session, e *Error) error {
	detail := ""
	if e.Code != CodeBusy {
		st, err := f.limiter.Status(ctx, FactorReauth, s.ID)
		if err != nil {
			return unavailable(err)
		}
		if st.Failures >= f.reauth || st.Locked {
			if w != nil {
				err = f.sessions.Discard(ctx, w, s)
			} else {
				err = f.sessions.Revoke(ctx, s)
			}
			if err != nil {
				return unavailable(err)
			}
			// licznik zakończonej sesji nie jest już potrzebny
			f.limiter.Reset(ctx, FactorReauth, s.ID)
			detail = "session-ended"
			e = &Error{Code: CodeReauthEnded, Message: "too many failed attempts; the session was ended", Factor: FactorReauth}
		}
	}
	reason := string(e.Code)
	if err := f.emit(ctx, event.Event{Code: event.ReauthFailed, AccountID: s.AccountID, SessionID: s.ID, Reason: reason, Detail: detail}); err != nil {
		return err
	}
	return e
}

// checkCode sprawdza kod jednorazowy albo zapasowy bez liczników składnika: przy ponownym uwierzytelnieniu próby
// liczy licznik sesji.
func (f *Flow) checkCode(ctx context.Context, gen store.TOTP, code string) (string, *Error) {
	code = cleanCode(code)
	if code == "" {
		return "", fail(CodeSecondFactor, "the account needs a one-time code")
	}
	wrong := fail(CodeCodeFailed, "the code is not right or was already used")
	if !isDigits(code) {
		if len(code) != backupChars {
			return "", wrong
		}
		if err := f.factors.UseBackupCode(ctx, gen.AccountID, backupHash(gen.AccountID, code)); err != nil {
			if isNotFound(err) {
				return "", wrong
			}
			return "", unavailable(err)
		}
		return MethodPasswordBackup, nil
	}
	if err := f.acceptCode(ctx, gen, code, false); err != nil {
		var fe *Error
		if errors.As(err, &fe) {
			return "", fe
		}
		return "", unavailable(err)
	}
	return MethodPasswordTOTP, nil
}

// recheck sprawdza ponownie składniki konta sesji i zwraca sposób. Próba jest policzona na sesji przed
// sprawdzeniem; każda odmowa jest zgłoszona zdarzeniem.
func (f *Flow) recheck(ctx context.Context, w http.ResponseWriter, s *session.Session, c Credentials, need Components) (store.Account, string, error) {
	var none store.Account
	if s == nil {
		return none, "", fail(CodeReauth, "the operation needs a session")
	}
	if need != AllComponents && need != OneComponent {
		return none, "", fail(CodeInvalid, "unknown components")
	}
	acc, err := f.account(ctx, s.AccountID)
	if err != nil {
		return none, "", err
	}
	if err := f.limiter.Begin(ctx, FactorReauth, s.ID, ""); err != nil {
		return none, "", f.reauthFailed(ctx, w, s, throttled(err, FactorReauth))
	}
	// od tej chwili próba jest policzona na sesji
	if acc.State != store.StateActive || acc.PasswordHash == "" {
		return none, "", f.reauthFailed(ctx, w, s, failed())
	}
	if err := f.hasher.Verify(ctx, c.Password, acc.PasswordHash); err != nil {
		var pe *password.Error
		if errors.As(err, &pe) && pe.Code == password.CodeBusy {
			return none, "", f.reauthFailed(ctx, w, s, fail(CodeBusy, "too many passwords are being checked at the same time"))
		}
		return none, "", f.reauthFailed(ctx, w, s, failed())
	}
	method := MethodPassword
	if need == AllComponents && f.factors != nil {
		gen, err := f.factors.TOTP(ctx, acc.ID)
		if err != nil && !isNotFound(err) {
			return none, "", unavailable(err)
		}
		if err == nil && gen.Confirmed {
			var fe *Error
			if method, fe = f.checkCode(ctx, gen, c.Code); fe != nil {
				if fe.Code == CodeUnavailable {
					return none, "", fe
				}
				return none, "", f.reauthFailed(ctx, w, s, fe)
			}
			if method == MethodPasswordBackup {
				if err := f.emit(ctx, event.Event{Code: event.BackupCodeUsed, AccountID: acc.ID, SessionID: s.ID, Notify: true, NotifyLogins: []string{acc.Login}}); err != nil {
					return none, "", err
				}
			}
		}
	}
	if err := f.limiter.Succeed(ctx, FactorReauth, s.ID); err != nil {
		return none, "", unavailable(err)
	}
	return acc, method, nil
}

// Reauthenticate checks the credentials of the owner of the session of the request again and renews the
// session: the browser gets a new token, the old one stops working, both time limits start anew and the
// operations that need a recent authentication ([CodeReauth]) work again. The password is always needed, and a
// one-time code or a backup code when the account has a second factor; the Login of c is ignored, because the
// account is that of the session.
//
// Failed attempts are counted on the session, apart from the counters of signing in: an attacker who holds a
// stolen session cannot lock the password of its owner, and gets only a few guesses. After
// [Config.ReauthAttempts] failures in a row the session is ended and the error has [CodeReauthEnded]. Other
// errors: [CodeReauth] when the request has no session, [CodeFailed], [CodeSecondFactor], [CodeCodeFailed],
// [CodeWait], [CodeBusy], [CodeUnavailable]. A missing code counts as a failure, so ask for the password and
// the code in one form ([Flow.SecondFactorOf] says whether the account needs a code).
func (f *Flow) Reauthenticate(ctx context.Context, w http.ResponseWriter, r *http.Request, c Credentials) (*session.Session, error) {
	if safeMethod(r) {
		return nil, fail(CodeMethod, "re-authentication must not be done with a GET, HEAD or OPTIONS request")
	}
	s, err := f.sessions.Load(ctx, r)
	if err != nil {
		var se *session.Error
		if errors.As(err, &se) && (se.Code == session.CodeNone || se.Code == session.CodeExpired) {
			return nil, fail(CodeReauth, "the operation needs a session")
		}
		return nil, unavailable(err)
	}
	acc, method, err := f.recheck(ctx, w, s, c, AllComponents)
	if err != nil {
		return nil, err
	}
	renewed, err := f.sessions.Renew(ctx, w, r, method)
	if err != nil {
		return nil, unavailable(err)
	}
	if err := f.emit(ctx, event.Event{Code: event.ReauthSucceeded, AccountID: acc.ID, SessionID: renewed.ID, Address: f.address(r), Method: method, Detail: "session-renewed"}); err != nil {
		f.sessions.Discard(ctx, w, renewed)
		return nil, err
	}
	return renewed, nil
}

// ConfirmIdentity checks the credentials of the owner of the session s again without changing the session,
// for one act that needs it, such as an electronic signature: call it in the request that performs the act and
// perform the act only when it returns nil. It does not renew the session and does not make the session
// recent for other operations; use [Flow.Reauthenticate] for that.
//
// need says what is checked: [AllComponents] or [OneComponent]. Failed attempts are counted and limited as for
// Reauthenticate, with the same errors; when the limit is reached the session is ended in the store, and the
// cookie the browser still holds stops working.
func (f *Flow) ConfirmIdentity(ctx context.Context, s *session.Session, c Credentials, need Components) (Confirmation, error) {
	if s != nil {
		if err := f.enrolled(s); err != nil {
			return Confirmation{}, err
		}
	}
	acc, method, err := f.recheck(ctx, nil, s, c, need)
	if err != nil {
		return Confirmation{}, err
	}
	if err := f.emit(ctx, event.Event{Code: event.ReauthSucceeded, AccountID: acc.ID, SessionID: s.ID, Method: method, Detail: "confirmed"}); err != nil {
		return Confirmation{}, err
	}
	return Confirmation{AccountID: acc.ID, SessionID: s.ID, Method: method, At: f.now()}, nil
}

// EndOtherSessions ends every session of the account of s except s itself and returns how many it ended. It
// needs a recent authentication ([CodeReauth]).
func (f *Flow) EndOtherSessions(ctx context.Context, s *session.Session) (int, error) {
	if s == nil || f.now().Sub(s.AuthenticatedAt) > f.fresh {
		return 0, fail(CodeReauth, "the operation needs a recent authentication")
	}
	if err := f.enrolled(s); err != nil {
		return 0, err
	}
	n, err := f.sessions.EndOthers(ctx, s)
	if err != nil {
		return 0, unavailable(err)
	}
	return n, f.emit(ctx, event.Event{Code: event.SessionsEnded, AccountID: s.AccountID, SessionID: s.ID})
}

// SessionExpired returns a function for [session.Config.Expired] that reports the expiry of a session to the
// sink as the event [event.SessionExpired]. now is the clock; nil means time.Now.
func SessionExpired(sink event.Sink, now func() time.Time) func(ctx context.Context, s *session.Session, limit string) error {
	if now == nil {
		now = time.Now
	}
	return func(ctx context.Context, s *session.Session, limit string) error {
		return sink(ctx, event.Event{Code: event.SessionExpired, At: now(), AccountID: s.AccountID, SessionID: s.ID, Detail: limit})
	}
}
