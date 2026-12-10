// Package flow puts the parts of the library together into whole operations. As of this version it has signing
// in with a password and signing out.
//
// [Flow.Login] does, in this order: asks the package throttle whether the attempt may be made, looks the account
// up, verifies the password, counts the failure or clears the counter, replaces a hash made with older
// parameters, and starts the session. An application can instead combine the packages itself; Login shows the
// order that keeps the guarantees below.
//
// # What an attacker cannot learn
//
// A wrong password, a login that does not exist, an account that is locked or disabled and an account without a
// password all get the same answer, [CodeFailed], and in each case one password is hashed, so the time of the
// answer does not tell them apart either. Delays and locks are counted by login, whether or not an account has
// it, so they do not reveal which logins exist. One limit remains: an account whose stored hash was made with
// other cost parameters than the current ones answers in a different time until its owner signs in once.
//
// Every error is an [*Error] with a fixed [Code].
package flow

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/polestorm/goauthgo/event"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/throttle"
	"github.com/polestorm/goauthgo/totp"
)

// Code is the stable identifier of an outcome of an operation.
type Code string

// The codes of all errors this package returns.
const (
	// CodeFailed: the login or the password is not right, or the account may not sign in. The answer is the
	// same in all these cases.
	CodeFailed Code = "login-failed"
	// CodeWait: there were too many failed attempts; RetryAfter says how long to wait. Nothing was checked.
	CodeWait Code = "login-wait"
	// CodeLocked: the password of this login is locked after too many failed attempts, until it is reset.
	CodeLocked Code = "login-locked"
	// CodeBusy: too many passwords are being hashed at the same time; nothing was checked. Try again.
	CodeBusy Code = "login-busy"
	// CodeUnavailable: a store failed; Err holds the cause. Nobody was signed in.
	CodeUnavailable Code = "login-unavailable"
	// CodeSecondFactor: the password is right and the account has a second factor, but no code was given. Ask
	// for the code and call Login again with the password and the code.
	CodeSecondFactor Code = "login-second-factor-required"
	// CodeCodeFailed: the password is right, but the one-time code or backup code is not, or was already used.
	CodeCodeFailed Code = "login-code-failed"
	// CodeReauth: the operation needs a session in which the user authenticated recently; sign in again.
	CodeReauth Code = "reauth-required"
	// CodeTOTPEnabled: the account already has a confirmed one-time password generator; disable it first.
	CodeTOTPEnabled Code = "totp-already-enabled"
	// CodeTOTPNotEnrolled: the account has no generator waiting for confirmation, or none at all.
	CodeTOTPNotEnrolled Code = "totp-not-enrolled"
	// CodePasswordChange: the login, the password and the code are right, but the password must be changed
	// before the account can sign in. Call ChangeRequiredPassword with the same credentials and a new password.
	CodePasswordChange Code = "login-password-change-required"
	// CodeResetInvalid: the reset token is not valid: it was never issued, was already used or has expired, or
	// its account may not sign in.
	CodeResetInvalid Code = "reset-invalid"
	// CodeLoginTaken: another account has the login.
	CodeLoginTaken Code = "login-taken"
	// CodeAccountNotFound: there is no account with the given identifier.
	CodeAccountNotFound Code = "account-not-found"
	// CodeNotAllowed: the operation is not allowed in the present state of the account.
	CodeNotAllowed Code = "account-not-allowed"
	// CodeReauthEnded: a re-authentication failed once too often and the session was ended; the user must sign
	// in again.
	CodeReauthEnded Code = "reauth-session-ended"
	// CodeSessionLimit: the account already has as many sessions as the session manager allows and the manager
	// refuses further sign-ins ([github.com/polestorm/goauthgo/session.Config.RefuseOverLimit]).
	CodeSessionLimit Code = "login-session-limit"
	// CodeEnrollRequired: the application requires a second factor ([Config.RequireSecondFactor]) and the
	// session was started with the password alone; until the user has set up a one-time password generator
	// the session can do nothing else.
	CodeEnrollRequired Code = "second-factor-enrollment-required"
	// CodeMethod: the operation changes state and was called for a request with the method GET, HEAD or
	// OPTIONS.
	CodeMethod Code = "flow-method"
	// CodeInvalid: the configuration is not usable.
	CodeInvalid Code = "flow-invalid"
)

// Error is the error type of this package.
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description. It never contains a login or a password.
	Message string
	// RetryAfter is how long to wait when Code is CodeWait.
	RetryAfter time.Duration
	// Factor names the factor that is delayed or locked when Code is CodeWait or CodeLocked: "password", "totp",
	// "backup" or "reauth".
	Factor string
	// Err is the underlying error when Code is CodeUnavailable, otherwise nil.
	Err error
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "flow: " + e.Message + " [" + string(e.Code) + "]"
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

func fail(code Code, message string) *Error { return &Error{Code: code, Message: message} }

func unavailable(err error) *Error {
	return &Error{Code: CodeUnavailable, Message: "signing in is not possible at the moment", Err: err}
}

// The names under which failed attempts are counted.
const (
	// FactorPassword counts wrong passwords of a login.
	FactorPassword = "password"
	// FactorTOTP counts wrong one-time codes of an account.
	FactorTOTP = "totp"
	// FactorBackup counts wrong backup codes of an account.
	FactorBackup = "backup"
	// FactorReauth counts failed re-authentications of a session.
	FactorReauth = "reauth"
)

// The methods a session started by [Flow.Login] carries.
const (
	// MethodPassword: the password alone.
	MethodPassword = "password"
	// MethodPasswordTOTP: the password and a one-time code.
	MethodPasswordTOTP = "password+totp"
	// MethodPasswordBackup: the password and a backup code.
	MethodPasswordBackup = "password+backup"
)

// DefaultFreshFor is how recently the user must have authenticated to change the second factor.
const DefaultFreshFor = 10 * time.Minute

// Config configures a [Flow]. Accounts, Hasher, Limiter and Sessions are required.
type Config struct {
	// Accounts holds the accounts.
	Accounts store.Accounts
	// Hasher verifies passwords.
	Hasher *password.Hasher
	// Limiter limits failed attempts.
	Limiter *throttle.Limiter
	// Sessions starts and ends sessions.
	Sessions *session.Manager
	// NormalizeLogin, when not nil, is applied to the login before it is looked up and counted, for example
	// trimming spaces, lower-casing the domain of an e-mail address and Unicode normalization. It must be the
	// function the application applies when it creates accounts. Nil means the login is used as given.
	NormalizeLogin func(login string) string
	// Address returns the client address of a request, by which failures are counted against guessing across
	// accounts. Nil means the host part of r.RemoteAddr; behind a reverse proxy that is the address of the
	// proxy, so give a function that reads the address the proxy reports.
	Address func(r *http.Request) string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// Factors holds the second factors. Nil means the application has none: Login never asks for a code and
	// the operations on the second factor fail with CodeInvalid.
	Factors store.Factors
	// RequireSecondFactor makes the second factor obligatory. An account without a generator still signs in
	// with its password, because it has no other way to set one up, but its session is restricted: the
	// operations of the Flow other than EnrollTOTP, ConfirmTOTP, Reauthenticate and Logout fail with
	// [CodeEnrollRequired], and [Flow.EnrollmentRequired] tells the application to show such a session nothing
	// but the enrolment page. The owner of an account cannot remove its generator ([Flow.DisableTOTP] fails
	// with [CodeNotAllowed]); an administrator still can. It needs Factors.
	RequireSecondFactor bool
	// Issuer is the name of the service that authenticator applications show next to the account.
	Issuer string
	// TOTP are the parameters of new one-time password generators. The zero value means the defaults of the
	// package totp.
	TOTP totp.Params
	// TOTPWindow is how many periods before and after the current one a code is accepted for. Zero means 1; a
	// negative value means only the current period.
	TOTPWindow int
	// Seal and Open, when not nil, are applied to the secret of a generator before it is stored and after it
	// is read, so that the application can keep it encrypted at rest with a key that is not in the database.
	// Give both or neither.
	Seal func(secret []byte) ([]byte, error)
	Open func(stored []byte) ([]byte, error)
	// FreshFor is how recently the user must have authenticated to set up or remove the second factor, to get
	// new backup codes, to change the login or to end the other sessions. Zero means [DefaultFreshFor].
	FreshFor time.Duration
	// ReauthAttempts is how many failed re-authentications in a row a session survives; the failure that
	// reaches the number ends the session. Zero means [DefaultReauthAttempts].
	ReauthAttempts int

	// Events receives every security event before the operation returns; an error from it fails the operation.
	// Nil means the events are dropped, which is acceptable only in tests.
	Events event.Sink
	// Policy decides which new passwords are allowed. Nil means the default policy of the package password.
	Policy *password.Policy
	// Resets holds password reset tokens. Nil means the application has no password reset: the reset
	// operations fail with CodeInvalid.
	Resets store.Resets
	// SendReset delivers a reset token to the owner of the account, usually by e-mail. RequestReset needs it.
	// It should hand the message over quickly, for example to a queue, so that the time of the answer does not
	// show whether the login has an account.
	SendReset func(ctx context.Context, m ResetMessage) error
	// ResetTTL is how long a reset token works. Zero means [DefaultResetTTL]; the maximum is [MaxResetTTL].
	ResetTTL time.Duration
	// NewID returns the identifier of a new account. Nil means 128 random bits in hexadecimal.
	NewID func() string
}

// Flow runs the operations. It is safe for concurrent use.
type Flow struct {
	accounts  store.Accounts
	hasher    *password.Hasher
	limiter   *throttle.Limiter
	sessions  *session.Manager
	normalize func(string) string
	address   func(*http.Request) string
	now       func() time.Time
	decoy     string // hasz, z którym porównujemy hasło, gdy nie ma konta do sprawdzenia

	factors store.Factors
	issuer  string
	totp    totp.Params
	window  int
	seal    func([]byte) ([]byte, error)
	open    func([]byte) ([]byte, error)
	fresh   time.Duration
	reauth  int

	events    event.Sink
	policy    *password.Policy
	resets    store.Resets
	sendReset func(context.Context, ResetMessage) error
	resetTTL  time.Duration
	newID     func() string
	second    bool
}

// New returns a Flow. It hashes one random password with the parameters of the Hasher, to have something to
// verify against when a login has no usable account. The error is an [*Error] with [CodeInvalid] when a required
// part is missing, and with [CodeBusy] when the hasher had no free slot.
func New(ctx context.Context, c Config) (*Flow, error) {
	if c.Accounts == nil || c.Hasher == nil || c.Limiter == nil || c.Sessions == nil {
		return nil, fail(CodeInvalid, "the configuration needs accounts, a hasher, a limiter and sessions")
	}
	f := &Flow{
		accounts: c.Accounts, hasher: c.Hasher, limiter: c.Limiter, sessions: c.Sessions,
		normalize: c.NormalizeLogin, address: c.Address, now: c.Now,
		factors: c.Factors, issuer: c.Issuer, window: c.TOTPWindow, seal: c.Seal, open: c.Open, fresh: c.FreshFor,
	}
	var ok bool
	if f.totp, ok = c.TOTP.Normalized(); !ok || (c.Seal == nil) != (c.Open == nil) || c.FreshFor < 0 ||
		c.TOTPWindow > totp.MaxWindow || strings.Contains(c.Issuer, ":") {
		return nil, fail(CodeInvalid, "the configuration of the second factor is not usable")
	}
	switch {
	case f.window == 0:
		f.window = 1
	case f.window < 0:
		f.window = 0
	}
	if f.second = c.RequireSecondFactor; f.second && c.Factors == nil {
		return nil, fail(CodeInvalid, "requiring a second factor needs a store for second factors")
	}
	if f.fresh == 0 {
		f.fresh = DefaultFreshFor
	}
	if f.reauth = c.ReauthAttempts; f.reauth == 0 {
		f.reauth = DefaultReauthAttempts
	}
	if f.reauth < 0 {
		return nil, fail(CodeInvalid, "the number of re-authentication attempts is negative")
	}
	f.events, f.policy, f.resets, f.sendReset, f.resetTTL, f.newID = c.Events, c.Policy, c.Resets, c.SendReset, c.ResetTTL, c.NewID
	if f.policy == nil {
		f.policy = &password.Policy{}
	}
	if f.resetTTL == 0 {
		f.resetTTL = DefaultResetTTL
	}
	if f.resetTTL < 0 || f.resetTTL > MaxResetTTL {
		return nil, fail(CodeInvalid, "the lifetime of reset tokens is outside its bounds")
	}
	if f.newID == nil {
		f.newID = randomID
	}
	if f.address == nil {
		f.address = remoteHost
	}
	if f.now == nil {
		f.now = time.Now
	}
	raw := make([]byte, 32)
	rand.Read(raw) // never fails: crypto/rand aborts the program when the system has no randomness
	decoy, err := c.Hasher.Hash(ctx, base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return nil, fail(CodeBusy, "the hasher had no free slot for the decoy hash")
	}
	f.decoy = decoy
	return f, nil
}

// remoteHost zwraca część adresową r.RemoteAddr ("192.0.2.7:1234", "[2001:db8::7]:1234").
func remoteHost(r *http.Request) string {
	a := r.RemoteAddr
	if strings.HasPrefix(a, "[") {
		if end := strings.IndexByte(a, ']'); end > 0 {
			return a[1:end]
		}
	}
	if i := strings.LastIndexByte(a, ':'); i >= 0 && strings.Count(a, ":") == 1 {
		return a[:i]
	}
	return a
}

func safeMethod(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
}

func failed() *Error { return fail(CodeFailed, "the login or the password is not right") }

// Credentials are what a user gives to sign in.
type Credentials struct {
	// Login is the login identifier.
	Login string
	// Password is the password.
	Password string
	// Code is the one-time code of the authenticator application or a backup code. It is needed only when the
	// account has a second factor; spaces and dashes in it are ignored.
	Code string
}

// emit przekazuje zdarzenie do haka aplikacji; błąd haka kończy operację błędem.
func (f *Flow) emit(ctx context.Context, e event.Event) error {
	if f.events == nil {
		return nil
	}
	e.At = f.now()
	if err := f.events(ctx, e); err != nil {
		return unavailable(err)
	}
	return nil
}

// refused zgłasza nieudane logowanie i zwraca jego błąd (albo błąd haka zdarzeń).
func (f *Flow) refused(ctx context.Context, accountID, address string, e *Error) error {
	if err := f.emit(ctx, event.Event{Code: event.LoginFailed, AccountID: accountID, Address: address, Reason: string(e.Code)}); err != nil {
		return err
	}
	return e
}

// authenticate sprawdza login, hasło i drugi składnik; zwraca konto i sposób uwierzytelnienia. Każda odmowa
// jest zgłoszona zdarzeniem.
func (f *Flow) authenticate(ctx context.Context, r *http.Request, c Credentials) (acc store.Account, method, address string, err error) {
	login, pw := c.Login, c.Password
	if f.normalize != nil {
		login = f.normalize(login)
	}
	address = f.address(r)
	if strings.IndexByte(address, 0) >= 0 {
		address = ""
	}
	if login == "" || strings.IndexByte(login, 0) >= 0 {
		return acc, "", address, f.refused(ctx, "", address, failed())
	}
	if err := f.limiter.Begin(ctx, FactorPassword, login, address); err != nil {
		return acc, "", address, f.refused(ctx, "", address, throttled(err, FactorPassword))
	}

	// od tej chwili próba jest policzona; każda droga kończy się porażką albo wyzerowaniem licznika
	hash, known := f.decoy, ""
	acc, err = f.accounts.AccountByLogin(ctx, login)
	switch {
	case err == nil:
		known = acc.ID
		if acc.State == store.StateActive && acc.PasswordHash != "" {
			hash = acc.PasswordHash
		}
	case isNotFound(err):
	default:
		return acc, "", address, unavailable(err)
	}
	usable := hash != f.decoy
	err = f.hasher.Verify(ctx, pw, hash)
	var pe *password.Error
	if errors.As(err, &pe) && pe.Code == password.CodeBusy {
		return acc, "", address, f.refused(ctx, known, address, fail(CodeBusy, "too many passwords are being checked at the same time"))
	}
	if err != nil || !usable {
		// zły hasz w magazynie (hash-…) też kończy się zwykłą odmową: nie zdradzamy stanu konta
		if err := f.limiter.Fail(ctx, address); err != nil {
			return acc, "", address, unavailable(err)
		}
		return acc, "", address, f.refused(ctx, known, address, failed())
	}
	if err := f.limiter.Succeed(ctx, FactorPassword, login); err != nil {
		return acc, "", address, unavailable(err)
	}
	method = MethodPassword
	if f.factors != nil {
		gen, err := f.factors.TOTP(ctx, acc.ID)
		if err != nil && !isNotFound(err) {
			return acc, "", address, unavailable(err)
		}
		if err == nil && gen.Confirmed {
			if method, err = f.secondFactor(ctx, gen, c.Code, address); err != nil {
				var fe *Error
				if errors.As(err, &fe) && fe.Code != CodeUnavailable {
					return acc, "", address, f.refused(ctx, acc.ID, address, fe)
				}
				return acc, "", address, err
			}
			if method == MethodPasswordBackup {
				if err := f.emit(ctx, event.Event{Code: event.BackupCodeUsed, AccountID: acc.ID, Address: address, Notify: true, NotifyLogins: []string{acc.Login}}); err != nil {
					return acc, "", address, err
				}
			}
		}
	}
	return acc, method, address, nil
}

// start zaczyna sesję po udanym uwierzytelnieniu i zgłasza logowanie; gdy hak zdarzeń zawiedzie, sesja jest
// wycofana.
func (f *Flow) start(ctx context.Context, w http.ResponseWriter, r *http.Request, acc store.Account, method, address string) (*session.Session, error) {
	s, err := f.sessions.Start(ctx, w, r, session.Start{AccountID: acc.ID, Method: method, Address: address})
	if err != nil {
		var se *session.Error
		if errors.As(err, &se) && se.Code == session.CodeLimit {
			return nil, fail(CodeSessionLimit, "the account has as many sessions as it may have")
		}
		return nil, unavailable(err)
	}
	if err := f.emit(ctx, event.Event{Code: event.LoginSucceeded, AccountID: acc.ID, SessionID: s.ID, Address: address, Method: method}); err != nil {
		f.sessions.Discard(ctx, w, s)
		return nil, err
	}
	return s, nil
}

// Login signs a user in and sets the session cookie on w. It returns the new session, or an [*Error]:
// [CodeFailed] when the login or the password is not right or the account may not sign in; [CodeSecondFactor]
// when the password is right but the account needs a code and none was given; [CodeCodeFailed] when the code is
// not right; [CodePasswordChange] when everything is right but the password must be changed first; [CodeWait]
// or [CodeLocked] when there were too many failed attempts; [CodeBusy]; [CodeUnavailable]. On any error no
// session is started and no cookie is set. Show the same message for CodeFailed whatever the login was.
//
// An account with a confirmed one-time password generator gets a session only after both the password and a
// code were checked in the same call. A one-time code is accepted once; a backup code works once and replaces
// the one-time code.
//
// After a successful sign-in a hash that was made with other parameters than the current ones is replaced; a
// failure to store the new hash does not fail the sign-in. Every outcome is reported as an event.
func (f *Flow) Login(ctx context.Context, w http.ResponseWriter, r *http.Request, c Credentials) (*session.Session, error) {
	if safeMethod(r) {
		return nil, fail(CodeMethod, "signing in must not be done with a GET, HEAD or OPTIONS request")
	}
	acc, method, address, err := f.authenticate(ctx, r, c)
	if err != nil {
		return nil, err
	}
	if acc.MustChangePassword {
		return nil, f.refused(ctx, acc.ID, address, fail(CodePasswordChange, "the password must be changed before signing in"))
	}
	if f.hasher.NeedsRehash(acc.PasswordHash) {
		if fresh, err := f.hasher.Hash(ctx, c.Password); err == nil {
			// nieudany zapis nie unieważnia logowania; następne logowanie spróbuje ponownie
			f.accounts.SetPassword(ctx, acc.ID, fresh, acc.MustChangePassword, acc.PasswordChangedAt)
		}
	}
	return f.start(ctx, w, r, acc, method, address)
}

// throttled zamienia odmowę ogranicznika na błąd operacji.
func throttled(err error, factor string) *Error {
	var te *throttle.Error
	if errors.As(err, &te) {
		switch te.Code {
		case throttle.CodeWait:
			return &Error{Code: CodeWait, Message: "too many failed attempts; wait before trying again", RetryAfter: te.RetryAfter, Factor: factor}
		case throttle.CodeLocked:
			return &Error{Code: CodeLocked, Message: "the factor is locked after too many failed attempts", Factor: factor}
		}
	}
	return unavailable(err)
}

func isNotFound(err error) bool {
	var e *store.Error
	return errors.As(err, &e) && e.Code == store.CodeNotFound
}

// Logout ends the session of the request and tells the browser to delete the cookie. A request without a
// session is not an error.
func (f *Flow) Logout(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	if safeMethod(r) {
		return fail(CodeMethod, "signing out must not be done with a GET, HEAD or OPTIONS request")
	}
	s, _ := f.sessions.Load(ctx, r)
	if err := f.sessions.End(ctx, w, r); err != nil {
		return unavailable(err)
	}
	if s != nil {
		return f.emit(ctx, event.Event{Code: event.Logout, AccountID: s.AccountID, SessionID: s.ID, Address: f.address(r)})
	}
	return nil
}
