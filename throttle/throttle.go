// Package throttle limits how often an authentication can be tried, so that passwords and codes cannot be
// guessed online.
//
// It keeps two kinds of counters of failed attempts:
//
//   - One for each factor of each account, for example the password of one login. After a few free attempts
//     every further failure makes the user wait longer before the next try (30 seconds, doubling up to an hour
//     by default). When the counter reaches the limit, by default 100 as in NIST SP 800-63B-4, section 3.2.2, the
//     factor is locked until [Limiter.Reset]: the password has to be reset or an administrator has to unlock it.
//     A successful authentication clears the counter.
//   - One for each client address, whatever the account, against trying one password on many accounts. It only
//     delays, never locks, and is forgotten after a quiet period. A success does not clear it, or an attacker
//     would clear it by signing in to an account of their own.
//
// # Use
//
//	if err := limiter.Begin(ctx, "password", login, address); err != nil {
//		// *throttle.Error with CodeWait (and RetryAfter) or CodeLocked: do not check the password
//	}
//	if passwordMatches {
//		limiter.Succeed(ctx, "password", login)
//	} else {
//		limiter.Fail(ctx, address)
//	}
//
// Begin counts the attempt on the account before the password is checked, and Succeed takes it back. Of
// several requests that arrive at the same moment only one is let through, so guessing cannot be sped up by
// sending requests in parallel. An attempt that is refused is not counted: waiting out the delay is enough, and
// retries during the delay do not bring the lock closer.
//
// # Locking someone else out
//
// Anyone who knows a login can make its owner wait, and with enough failures lock the password. The delays keep
// that slow: with the default policy 100 failures take almost four days. During that time the owner is delayed
// too, but every successful sign-in of the owner clears the counter, and the lock is lifted by a password reset. Counters are kept by login, not by
// account, so the answers do not reveal whether a login exists.
//
// The store receives only SHA-256 hashes of what is counted, never a login or an address.
package throttle

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/polestorm/goauthgo/store"
)

// Code is the stable identifier of an error of this package.
type Code string

// The codes of all errors this package returns.
const (
	// CodeWait: the attempt comes too soon after a failure. RetryAfter says how long to wait.
	CodeWait Code = "throttle-wait"
	// CodeLocked: the factor has reached the limit of failed attempts and stays locked until it is reset.
	CodeLocked Code = "throttle-locked"
	// CodeInvalid: the configuration or the arguments are not usable.
	CodeInvalid Code = "throttle-invalid"
	// CodeStore: the store failed; Err holds its error. The attempt must not proceed.
	CodeStore Code = "throttle-store-failure"
)

// Error is the error type of this package.
type Error struct {
	// Code is the stable reason.
	Code Code
	// Message is a short English description. It never contains a login or an address.
	Message string
	// RetryAfter is how long to wait before the next attempt when Code is CodeWait.
	RetryAfter time.Duration
	// Err is the error of the store when Code is CodeStore, otherwise nil.
	Err error
}

// Error returns the message with the code.
func (e *Error) Error() string {
	return "throttle: " + e.Message + " [" + string(e.Code) + "]"
}

// Unwrap returns the error of the store.
func (e *Error) Unwrap() error { return e.Err }

func storeFailure(err error) *Error {
	return &Error{Code: CodeStore, Message: "the attempt store failed", Err: err}
}

// MaxLimit is the greatest limit of consecutive failed attempts on one factor of one account that NIST SP
// 800-63B-4, section 3.2.2, allows.
const MaxLimit = 100

// Policy says how failures turn into delays and a lock.
type Policy struct {
	// Free is how many failures in a row cause no delay.
	Free int
	// BaseDelay is the delay after the first failure beyond Free; it doubles with every further failure.
	BaseDelay time.Duration
	// MaxDelay is the longest delay.
	MaxDelay time.Duration
	// Limit is the number of failures at which the counter locks. Zero means it never locks.
	Limit int
	// Forget is the quiet time after which the failures are forgotten. Zero means never.
	Forget time.Duration
}

// DefaultAccountPolicy returns the policy for a factor of an account: 3 free attempts, then delays from 30
// seconds doubling up to 1 hour, a lock at 100 failures, nothing forgotten without a success.
func DefaultAccountPolicy() Policy {
	return Policy{Free: 3, BaseDelay: 30 * time.Second, MaxDelay: time.Hour, Limit: MaxLimit}
}

// DefaultAddressPolicy returns the policy for a client address: 10 free failures, then delays from 5 seconds
// doubling up to 15 minutes, no lock, forgotten after 30 minutes without a failure.
func DefaultAddressPolicy() Policy {
	return Policy{Free: 10, BaseDelay: 5 * time.Second, MaxDelay: 15 * time.Minute, Forget: 30 * time.Minute}
}

func (p Policy) valid() bool {
	return p.Free >= 0 && p.BaseDelay >= 0 && p.MaxDelay >= p.BaseDelay && p.Limit >= 0 && p.Forget >= 0
}

// Delay returns how long to wait after the given number of failures in a row.
func (p Policy) Delay(failures int) time.Duration {
	if failures <= p.Free || p.BaseDelay <= 0 {
		return 0
	}
	d := p.BaseDelay
	for i := p.Free + 1; i < failures && d < p.MaxDelay; i++ {
		d *= 2
	}
	return min(d, p.MaxDelay)
}

// Config configures a [Limiter]. Only Store is required.
type Config struct {
	// Store keeps the counters.
	Store store.Attempts
	// Account is the policy for a factor of an account. The zero value means [DefaultAccountPolicy]. Its Limit
	// must be between 1 and [MaxLimit].
	Account Policy
	// Address is the policy for a client address. The zero value means [DefaultAddressPolicy].
	Address Policy
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Limiter counts failed attempts and says whether a new attempt may be made. It is safe for concurrent use.
type Limiter struct {
	store   store.Attempts
	account Policy
	address Policy
	now     func() time.Time
}

// New returns a Limiter. The error is an [*Error] with [CodeInvalid] when the store is missing, a policy has a
// negative value or a longest delay below the first one, or the limit of the account policy is not between 1
// and [MaxLimit].
func New(c Config) (*Limiter, error) {
	if c.Store == nil {
		return nil, &Error{Code: CodeInvalid, Message: "the configuration has no store"}
	}
	if c.Account == (Policy{}) {
		c.Account = DefaultAccountPolicy()
	}
	if c.Address == (Policy{}) {
		c.Address = DefaultAddressPolicy()
	}
	if !c.Account.valid() || !c.Address.valid() || c.Account.Limit < 1 || c.Account.Limit > MaxLimit {
		return nil, &Error{Code: CodeInvalid, Message: "a policy is not usable"}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Limiter{store: c.Store, account: c.Account, address: c.Address, now: c.Now}, nil
}

// keyOf liczy klucz licznika: SHA-256 z rodzaju i nazw oddzielonych bajtem zerowym (nazwy nie mogą go zawierać,
// więc różne pary nie dają tego samego wejścia).
func keyOf(kind string, parts ...string) store.AttemptKey {
	h := sha256.New()
	h.Write([]byte("goauthgo attempts v1\x00" + kind))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	var k store.AttemptKey
	h.Sum(k[:0])
	return k
}

func hasZero(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return true
		}
	}
	return false
}

// current zwraca licznik po zastosowaniu zapominania.
func (l *Limiter) current(ctx context.Context, k store.AttemptKey, p Policy, now time.Time) (stored, effective store.AttemptCount, err error) {
	stored, err = l.store.AttemptCount(ctx, k)
	if err != nil {
		return stored, stored, storeFailure(err)
	}
	effective = stored
	if p.Forget > 0 && stored.Failures > 0 && !stored.Locked && now.Sub(stored.LastAt) >= p.Forget {
		effective = store.AttemptCount{}
	}
	return stored, effective, nil
}

// refusal mówi, czy przy danym liczniku wolno próbować.
func refusal(c store.AttemptCount, p Policy, now time.Time) *Error {
	if c.Locked {
		return &Error{Code: CodeLocked, Message: "too many failed attempts; the factor is locked"}
	}
	if wait := c.LastAt.Add(p.Delay(c.Failures)).Sub(now); c.Failures > 0 && wait > 0 {
		return &Error{Code: CodeWait, Message: "too many failed attempts; wait before trying again", RetryAfter: wait}
	}
	return nil
}

func isConflict(err error) bool {
	var e *store.Error
	return errors.As(err, &e) && e.Code == store.CodeConflict
}

// casRounds ogranicza powtórzenia zamiany licznika przy równoczesnych zmianach.
const casRounds = 8

// Begin asks whether an attempt may be made on the factor of the subject from the address, and counts it on
// the subject. factor names what is tried, for example "password"; subject is the login or the account it is
// tried on; address is the client address, or empty when it is not known. Begin returns nil when the attempt
// may proceed; then call [Limiter.Succeed] or [Limiter.Fail] with its outcome. It returns an [*Error] with
// [CodeWait] or [CodeLocked] when it may not; such an attempt is not counted.
func (l *Limiter) Begin(ctx context.Context, factor, subject, address string) error {
	if factor == "" || subject == "" || hasZero(factor) || hasZero(subject) || hasZero(address) {
		return &Error{Code: CodeInvalid, Message: "an attempt needs a factor and a subject"}
	}
	now := l.now()
	if address != "" {
		_, c, err := l.current(ctx, keyOf("address", address), l.address, now)
		if err != nil {
			return err
		}
		if r := refusal(c, l.address, now); r != nil {
			return r
		}
	}
	k := keyOf("account", factor, subject)
	for range casRounds {
		stored, c, err := l.current(ctx, k, l.account, now)
		if err != nil {
			return err
		}
		if r := refusal(c, l.account, now); r != nil {
			return r
		}
		next := store.AttemptCount{Failures: c.Failures + 1, LastAt: now, Locked: c.Failures+1 >= l.account.Limit}
		err = l.store.SetAttemptCount(ctx, k, stored, next)
		if err == nil {
			return nil
		}
		if !isConflict(err) {
			return storeFailure(err)
		}
		// ktoś inny policzył próbę w tej samej chwili: czytamy od nowa i najpewniej odmawiamy
	}
	return &Error{Code: CodeWait, Message: "too many attempts at the same time; try again", RetryAfter: time.Second}
}

// Succeed records that the attempt let through by [Limiter.Begin] succeeded: the counter of the factor of the
// subject is cleared.
func (l *Limiter) Succeed(ctx context.Context, factor, subject string) error {
	return l.Reset(ctx, factor, subject)
}

// Fail records that the attempt let through by [Limiter.Begin] failed: the failure is counted on the address.
// The subject was already counted by Begin. An empty address counts nothing.
func (l *Limiter) Fail(ctx context.Context, address string) error {
	if address == "" || hasZero(address) {
		return nil
	}
	now := l.now()
	k := keyOf("address", address)
	for range casRounds {
		stored, c, err := l.current(ctx, k, l.address, now)
		if err != nil {
			return err
		}
		err = l.store.SetAttemptCount(ctx, k, stored, store.AttemptCount{Failures: c.Failures + 1, LastAt: now})
		if err == nil {
			return nil
		}
		if !isConflict(err) {
			return storeFailure(err)
		}
	}
	return nil // licznik adresu rośnie i tak, zmieniany przez inne żądania z tego samego adresu
}

// Count counts one occurrence of something that should not happen often, such as a request for a password
// reset for one login, and says whether it may proceed. It uses the address policy: after the free occurrences
// each further one must wait, nothing is ever locked, and the counter is forgotten after a quiet period. name
// says what is counted and key for whom. It returns nil, or an [*Error] with [CodeWait]; a refused occurrence is
// not counted.
func (l *Limiter) Count(ctx context.Context, name, key string) error {
	if name == "" || key == "" || hasZero(name) || hasZero(key) {
		return &Error{Code: CodeInvalid, Message: "a counter needs a name and a key"}
	}
	now := l.now()
	k := keyOf("count", name, key)
	for range casRounds {
		stored, c, err := l.current(ctx, k, l.address, now)
		if err != nil {
			return err
		}
		if r := refusal(c, l.address, now); r != nil {
			return r
		}
		err = l.store.SetAttemptCount(ctx, k, stored, store.AttemptCount{Failures: c.Failures + 1, LastAt: now})
		if err == nil {
			return nil
		}
		if !isConflict(err) {
			return storeFailure(err)
		}
	}
	return &Error{Code: CodeWait, Message: "too many attempts at the same time; try again", RetryAfter: time.Second}
}

// Reset clears the counter of the factor of the subject and so lifts its delay and its lock. Call it when an
// administrator unlocks the factor or when the factor is replaced, for example after a password reset.
func (l *Limiter) Reset(ctx context.Context, factor, subject string) error {
	if factor == "" || subject == "" || hasZero(factor) || hasZero(subject) {
		return &Error{Code: CodeInvalid, Message: "an attempt needs a factor and a subject"}
	}
	if err := l.store.ResetAttempts(ctx, keyOf("account", factor, subject)); err != nil {
		return storeFailure(err)
	}
	return nil
}

// Status describes a counter.
type Status struct {
	// Failures is the number of failed attempts counted.
	Failures int
	// Locked says that the limit is reached and only a reset lifts it.
	Locked bool
	// RetryAt is when the next attempt may be made; the zero time means now.
	RetryAt time.Time
}

// Status returns the state of the counter of the factor of the subject without changing it.
func (l *Limiter) Status(ctx context.Context, factor, subject string) (Status, error) {
	now := l.now()
	_, c, err := l.current(ctx, keyOf("account", factor, subject), l.account, now)
	if err != nil {
		return Status{}, err
	}
	st := Status{Failures: c.Failures, Locked: c.Locked}
	if at := c.LastAt.Add(l.account.Delay(c.Failures)); c.Failures > 0 && !st.Locked && at.After(now) {
		st.RetryAt = at
	}
	return st, nil
}

// Sweep removes the counters that are not locked and have not changed for the given time, and returns how many
// it removed. The time must not be shorter than the longest delay of both policies, because a removed counter no
// longer delays. Locked counters stay until [Limiter.Reset].
func (l *Limiter) Sweep(ctx context.Context, unchangedFor time.Duration) (int, error) {
	if unchangedFor < max(l.account.MaxDelay, l.address.MaxDelay) {
		return 0, &Error{Code: CodeInvalid, Message: "the time is shorter than the longest delay"}
	}
	n, err := l.store.DeleteAttemptsBefore(ctx, l.now().Add(-unchangedFor))
	if err != nil {
		return 0, storeFailure(err)
	}
	return n, nil
}
