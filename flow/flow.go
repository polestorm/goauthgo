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
	// Factor names the factor that is delayed or locked when Code is CodeWait or CodeLocked: "password", "totp"
	// or "backup".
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
	// FreshFor is how recently the user must have authenticated to set up or remove the second factor or to
	// get new backup codes. Zero means [DefaultFreshFor].
	FreshFor time.Duration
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
	if f.fresh == 0 {
		f.fresh = DefaultFreshFor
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

// Login signs a user in and sets the session cookie on w. It returns the new session, or an [*Error]:
// [CodeFailed] when the login or the password is not right or the account may not sign in; [CodeSecondFactor]
// when the password is right but the account needs a code and none was given; [CodeCodeFailed] when the code is
// not right; [CodeWait] or [CodeLocked] when there were too many failed attempts; [CodeBusy];
// [CodeUnavailable]. On any error no session is started and no cookie is set. Show the same message for
// CodeFailed whatever the login was.
//
// An account with a confirmed one-time password generator gets a session only after both the password and a
// code were checked in the same call. A one-time code is accepted once; a backup code works once and replaces
// the one-time code.
//
// After a successful sign-in a hash that was made with other parameters than the current ones is replaced; a
// failure to store the new hash does not fail the sign-in.
func (f *Flow) Login(ctx context.Context, w http.ResponseWriter, r *http.Request, c Credentials) (*session.Session, error) {
	login, pw := c.Login, c.Password
	if safeMethod(r) {
		return nil, fail(CodeMethod, "signing in must not be done with a GET, HEAD or OPTIONS request")
	}
	if f.normalize != nil {
		login = f.normalize(login)
	}
	if login == "" || strings.IndexByte(login, 0) >= 0 {
		return nil, failed()
	}
	address := f.address(r)
	if strings.IndexByte(address, 0) >= 0 {
		address = ""
	}
	if err := f.limiter.Begin(ctx, FactorPassword, login, address); err != nil {
		return nil, throttled(err, FactorPassword)
	}

	// od tej chwili próba jest policzona; każda droga kończy się porażką albo wyzerowaniem licznika
	hash, id := f.decoy, ""
	acc, err := f.accounts.AccountByLogin(ctx, login)
	var se *store.Error
	switch {
	case err == nil:
		if acc.State == store.StateActive && acc.PasswordHash != "" {
			hash, id = acc.PasswordHash, acc.ID
		}
	case errors.As(err, &se) && se.Code == store.CodeNotFound:
	default:
		return nil, unavailable(err)
	}
	err = f.hasher.Verify(ctx, pw, hash)
	var pe *password.Error
	if errors.As(err, &pe) && pe.Code == password.CodeBusy {
		return nil, fail(CodeBusy, "too many passwords are being checked at the same time")
	}
	if err != nil || id == "" {
		// zły hasz w magazynie (hash-…) też kończy się zwykłą odmową: nie zdradzamy stanu konta
		if err := f.limiter.Fail(ctx, address); err != nil {
			return nil, unavailable(err)
		}
		return nil, failed()
	}
	if err := f.limiter.Succeed(ctx, FactorPassword, login); err != nil {
		return nil, unavailable(err)
	}
	method := MethodPassword
	if f.factors != nil {
		gen, err := f.factors.TOTP(ctx, id)
		if err != nil && !isNotFound(err) {
			return nil, unavailable(err)
		}
		if err == nil && gen.Confirmed {
			if method, err = f.secondFactor(ctx, gen, c.Code, address); err != nil {
				return nil, err
			}
		}
	}
	if f.hasher.NeedsRehash(hash) {
		if fresh, err := f.hasher.Hash(ctx, pw); err == nil {
			// nieudany zapis nie unieważnia logowania; następne logowanie spróbuje ponownie
			f.accounts.SetPassword(ctx, id, fresh, acc.MustChangePassword, acc.PasswordChangedAt)
		}
	}
	s, err := f.sessions.Start(ctx, w, r, session.Start{AccountID: id, Method: method, Address: address})
	if err != nil {
		return nil, unavailable(err)
	}
	return s, nil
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
	if err := f.sessions.End(ctx, w, r); err != nil {
		return unavailable(err)
	}
	return nil
}
