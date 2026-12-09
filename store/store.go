// Package store defines what the library keeps between requests and the interfaces through which it keeps it.
//
// The library itself opens no files and no connections. An application gives it an implementation of these
// interfaces: [github.com/polestorm/goauthgo/sqlstore] for PostgreSQL, [github.com/polestorm/goauthgo/memstore]
// for tests and demonstrations, or its own. An implementation of its own is checked with the tests of
// [github.com/polestorm/goauthgo/storetest].
//
// # Contract
//
// Every method is safe for concurrent use and atomic: it takes effect completely or not at all. Every error is
// an [*Error] with a fixed [Code]. Times keep at least microsecond precision and denote the same instant when
// read back; the location may change. Nothing here is ever a secret in clear text: a session is stored under the
// SHA-256 hash of its token, a password as a PHC string.
package store

import (
	"context"
	"time"
)

// Code is the stable identifier of an error of a store.
type Code string

// The codes of all errors a store returns.
const (
	// CodeNotFound: the record, or a record it refers to, does not exist.
	CodeNotFound Code = "store-not-found"
	// CodeConflict: a record with the same identifier, login or token hash already exists.
	CodeConflict Code = "store-conflict"
	// CodeInvalid: the record cannot be stored as given, for example its identifier is empty.
	CodeInvalid Code = "store-invalid"
	// CodeFailure: the store could not do the operation; Err holds the cause, such as a database error.
	CodeFailure Code = "store-failure"
)

// Error is the error type of every store.
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description. It never contains a login, a hash or a token.
	Message string
	// Err is the underlying error when Code is CodeFailure, otherwise nil.
	Err error
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "store: " + e.Message + " [" + string(e.Code) + "]"
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

// Fail returns an [*Error]. It is meant for implementations of the interfaces.
func Fail(code Code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, Err: cause}
}

// AccountState says whether an account may sign in.
type AccountState string

// The states of an account. There is no deleted state: accounts are never removed.
const (
	// StateActive: the account may sign in.
	StateActive AccountState = "active"
	// StateLocked: an administrator has locked the account; it may be unlocked.
	StateLocked AccountState = "locked"
	// StateDisabled: the account is closed. Its login stays taken.
	StateDisabled AccountState = "disabled"
)

// Valid reports whether s is one of the defined states.
func (s AccountState) Valid() bool {
	return s == StateActive || s == StateLocked || s == StateDisabled
}

// Account is the record of one account.
type Account struct {
	// ID is the immutable identifier of the account. It is not the login and never changes.
	ID string
	// Login is the login identifier, such as a normalized e-mail address. It is unique among all accounts,
	// whatever their state, and can be changed.
	Login string
	// PasswordHash is the PHC string of the password, or empty when the account has no password.
	PasswordHash string
	// State says whether the account may sign in.
	State AccountState
	// MustChangePassword says that the next sign-in has to end with a change of the password.
	MustChangePassword bool
	// CreatedAt is when the account was created.
	CreatedAt time.Time
	// PasswordChangedAt is when PasswordHash was last set, or the zero time when it never was.
	PasswordChangedAt time.Time
}

// Accounts stores accounts. It has no method that removes an account or changes its ID.
type Accounts interface {
	// CreateAccount stores a new account. It fails with CodeConflict when the ID or the login is taken and with
	// CodeInvalid when the ID or the login is empty or the state is not a defined one.
	CreateAccount(ctx context.Context, a Account) error
	// Account returns the account with the given ID, or CodeNotFound.
	Account(ctx context.Context, id string) (Account, error)
	// AccountByLogin returns the account with exactly the given login, or CodeNotFound.
	AccountByLogin(ctx context.Context, login string) (Account, error)
	// SetPassword replaces the password hash, the flag MustChangePassword and the time PasswordChangedAt.
	SetPassword(ctx context.Context, id, hash string, mustChange bool, at time.Time) error
	// SetAccountState replaces the state. It fails with CodeInvalid when the state is not a defined one.
	SetAccountState(ctx context.Context, id string, state AccountState) error
	// SetLogin replaces the login. It fails with CodeConflict when another account has it and with CodeInvalid
	// when it is empty.
	SetLogin(ctx context.Context, id, login string) error
}

// TokenHash is the SHA-256 hash of a session token. The token itself never reaches a store.
type TokenHash [32]byte

// Session is the record of one session.
type Session struct {
	// TokenHash identifies the session.
	TokenHash TokenHash
	// AccountID is the account the session belongs to.
	AccountID string
	// AuthenticatedAt is when the user last proved who they are in this session: at sign-in or at the last
	// re-authentication. The absolute time limit counts from it.
	AuthenticatedAt time.Time
	// LastSeenAt is the last recorded activity. The inactivity limit counts from it.
	LastSeenAt time.Time
	// Method names how the user authenticated, for example "password" or "password+totp".
	Method string
	// Address is the client address the application reported at sign-in; it may be empty.
	Address string
}

// Sessions stores sessions.
type Sessions interface {
	// CreateSession stores a new session. It fails with CodeConflict when the token hash exists, with
	// CodeNotFound when the account does not and with CodeInvalid when the account ID is empty.
	CreateSession(ctx context.Context, s Session) error
	// Session returns the session with the given token hash, or CodeNotFound.
	Session(ctx context.Context, h TokenHash) (Session, error)
	// TouchSession sets LastSeenAt. It fails with CodeNotFound when the session no longer exists.
	TouchSession(ctx context.Context, h TokenHash, at time.Time) error
	// ReplaceSession removes the session old and stores s in one step. It fails with CodeNotFound, storing
	// nothing, when old does not exist: of two concurrent replacements of one session exactly one succeeds.
	ReplaceSession(ctx context.Context, old TokenHash, s Session) error
	// DeleteSession removes the session. Removing a session that does not exist is not an error.
	DeleteSession(ctx context.Context, h TokenHash) error
	// DeleteAccountSessions removes the sessions of the account except those listed in keep, and returns how
	// many it removed.
	DeleteAccountSessions(ctx context.Context, accountID string, keep ...TokenHash) (int, error)
	// DeleteAllSessions removes every session and returns how many there were.
	DeleteAllSessions(ctx context.Context) (int, error)
	// DeleteSessionsBefore removes the sessions last seen before idle or authenticated before absolute, and
	// returns how many it removed. It is the periodic cleaning of expired sessions.
	DeleteSessionsBefore(ctx context.Context, idle, absolute time.Time) (int, error)
	// AccountSessions returns the sessions of the account, oldest authentication first.
	AccountSessions(ctx context.Context, accountID string) ([]Session, error)
}

// AttemptKey identifies one counter of failed attempts. The library builds it as the SHA-256 hash of what is
// being counted (a factor of an account, a client address), so a store never holds a login someone typed.
type AttemptKey [32]byte

// AttemptCount is the state of one counter of failed attempts.
type AttemptCount struct {
	// Failures is the number of attempts counted since the counter was last reset.
	Failures int
	// LastAt is when the last of them was counted, or the zero time when Failures is zero.
	LastAt time.Time
	// Locked marks a counter that has reached its limit. A locked counter is kept until it is reset; the
	// periodic cleaning does not remove it.
	Locked bool
}

// Attempts stores counters of failed authentication attempts.
type Attempts interface {
	// AttemptCount returns the counter, or the zero value when there is none.
	AttemptCount(ctx context.Context, k AttemptKey) (AttemptCount, error)
	// SetAttemptCount replaces the counter with next if it still equals old (compare and swap); a zero old
	// means there must be no counter yet. It fails with CodeConflict, changing nothing, when the counter has
	// changed in the meantime: of several concurrent callers that read the same state exactly one succeeds.
	// It fails with CodeInvalid when next.Failures is not positive.
	SetAttemptCount(ctx context.Context, k AttemptKey, old, next AttemptCount) error
	// ResetAttempts removes the counter. Removing a counter that does not exist is not an error.
	ResetAttempts(ctx context.Context, k AttemptKey) error
	// DeleteAttemptsBefore removes the counters that are not locked and were last counted before t, and returns
	// how many it removed. It is the periodic cleaning of counters nobody uses any more.
	DeleteAttemptsBefore(ctx context.Context, t time.Time) (int, error)
}

// TOTP is the record of the one-time password generator of an account.
type TOTP struct {
	// AccountID is the account the generator belongs to. An account has at most one.
	AccountID string
	// Secret is the shared secret as the library hands it over: the raw secret, or what the application's own
	// function made of it to keep it encrypted at rest.
	Secret []byte
	// Algorithm, Digits and Period are the parameters of the codes.
	Algorithm string
	Digits    int
	Period    int
	// Confirmed says that the user has proved with a code that their application holds the secret. Only a
	// confirmed generator is required at sign-in.
	Confirmed bool
	// LastStep is the number of the period of the last accepted code, or 0 when none was accepted yet.
	LastStep int64
	// CreatedAt is when the secret was made.
	CreatedAt time.Time
}

// CodeHash is the SHA-256 hash of a backup code. The code itself never reaches a store.
type CodeHash [32]byte

// Factors stores the second factors of accounts: one-time password generators and backup codes.
type Factors interface {
	// PutTOTP stores the generator of an account, replacing the one it had. It fails with CodeNotFound when
	// the account does not exist and with CodeInvalid when the account ID or the secret is empty.
	PutTOTP(ctx context.Context, t TOTP) error
	// TOTP returns the generator of the account, or CodeNotFound.
	TOTP(ctx context.Context, accountID string) (TOTP, error)
	// DeleteTOTP removes the generator of the account. Removing one that does not exist is not an error.
	DeleteTOTP(ctx context.Context, accountID string) error
	// UseTOTPStep records that a code of the period step was accepted: it sets LastStep to step, and Confirmed
	// to true when confirm is set, but only if step is greater than the stored LastStep. It fails with
	// CodeConflict, changing nothing, when it is not (the code was already used), and with CodeNotFound when
	// the account has no generator. Of concurrent calls with the same step exactly one succeeds.
	UseTOTPStep(ctx context.Context, accountID string, step int64, confirm bool) error
	// ReplaceBackupCodes replaces all backup codes of the account with the given ones; an empty list removes
	// them. It fails with CodeNotFound when the account does not exist.
	ReplaceBackupCodes(ctx context.Context, accountID string, codes []CodeHash) error
	// UseBackupCode removes one backup code of the account. It fails with CodeNotFound when the account has
	// no such code (it was never issued or was already used): of concurrent calls exactly one succeeds.
	UseBackupCode(ctx context.Context, accountID string, code CodeHash) error
	// CountBackupCodes returns how many backup codes the account has left.
	CountBackupCodes(ctx context.Context, accountID string) (int, error)
}

// ResetToken is the record of one password reset token.
type ResetToken struct {
	// Hash is the SHA-256 hash of the token. The token itself never reaches a store.
	Hash TokenHash
	// AccountID is the account whose password the token may set.
	AccountID string
	// ExpiresAt is when the token stops working.
	ExpiresAt time.Time
}

// Resets stores password reset tokens.
type Resets interface {
	// PutResetToken stores a new token. It fails with CodeConflict when the hash exists, with CodeNotFound when
	// the account does not and with CodeInvalid when the account ID is empty.
	PutResetToken(ctx context.Context, t ResetToken) error
	// ResetToken returns the token with the given hash without using it, or CodeNotFound.
	ResetToken(ctx context.Context, h TokenHash) (ResetToken, error)
	// TakeResetToken removes the token and returns it. It fails with CodeNotFound when the token does not exist
	// (it was never issued or was already used): of concurrent calls exactly one succeeds.
	TakeResetToken(ctx context.Context, h TokenHash) (ResetToken, error)
	// DeleteAccountResetTokens removes all tokens of the account and returns how many there were.
	DeleteAccountResetTokens(ctx context.Context, accountID string) (int, error)
	// DeleteResetTokensBefore removes the tokens that expired before t and returns how many it removed.
	DeleteResetTokensBefore(ctx context.Context, t time.Time) (int, error)
}

// Store is everything the library stores.
type Store interface {
	Accounts
	Sessions
	Attempts
	Factors
	Resets
}
