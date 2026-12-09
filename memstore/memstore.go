// Package memstore keeps accounts and sessions in memory. It is meant for tests and demonstrations: everything
// is lost when the program stops, and nothing is shared between processes. Use
// [github.com/polestorm/goauthgo/sqlstore] in production.
package memstore

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/polestorm/goauthgo/store"
)

// Store is an in-memory [store.Store]. A new Store is empty: it holds no accounts until the application creates
// one. It is safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	accounts map[string]*store.Account // według ID
	logins   map[string]string         // login → ID
	sessions map[store.TokenHash]store.Session
	attempts map[store.AttemptKey]store.AttemptCount
	totp     map[string]store.TOTP
	codes    map[string]map[store.CodeHash]bool
	resets   map[store.TokenHash]store.ResetToken
}

var _ store.Store = (*Store)(nil)

// New returns an empty Store.
func New() *Store {
	return &Store{
		accounts: map[string]*store.Account{}, logins: map[string]string{},
		sessions: map[store.TokenHash]store.Session{}, attempts: map[store.AttemptKey]store.AttemptCount{},
		totp: map[string]store.TOTP{}, codes: map[string]map[store.CodeHash]bool{},
		resets: map[store.TokenHash]store.ResetToken{},
	}
}

func notFound(what string) error { return store.Fail(store.CodeNotFound, what+" does not exist", nil) }

// CreateAccount implements [store.Accounts].
func (s *Store) CreateAccount(_ context.Context, a store.Account) error {
	if a.ID == "" || a.Login == "" || !a.State.Valid() {
		return store.Fail(store.CodeInvalid, "the account needs an ID, a login and a defined state", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.accounts[a.ID]; taken {
		return store.Fail(store.CodeConflict, "the account ID is taken", nil)
	}
	if _, taken := s.logins[a.Login]; taken {
		return store.Fail(store.CodeConflict, "the login is taken", nil)
	}
	s.accounts[a.ID] = &a
	s.logins[a.Login] = a.ID
	return nil
}

// Account implements [store.Accounts].
func (s *Store) Account(_ context.Context, id string) (store.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return store.Account{}, notFound("the account")
	}
	return *a, nil
}

// AccountByLogin implements [store.Accounts].
func (s *Store) AccountByLogin(_ context.Context, login string) (store.Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.logins[login]
	if !ok {
		return store.Account{}, notFound("the account")
	}
	return *s.accounts[id], nil
}

// SetPassword implements [store.Accounts].
func (s *Store) SetPassword(_ context.Context, id, hash string, mustChange bool, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return notFound("the account")
	}
	a.PasswordHash, a.MustChangePassword, a.PasswordChangedAt = hash, mustChange, at
	return nil
}

// SetAccountState implements [store.Accounts].
func (s *Store) SetAccountState(_ context.Context, id string, state store.AccountState) error {
	if !state.Valid() {
		return store.Fail(store.CodeInvalid, "the state is not a defined one", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return notFound("the account")
	}
	a.State = state
	return nil
}

// SetLogin implements [store.Accounts].
func (s *Store) SetLogin(_ context.Context, id, login string) error {
	if login == "" {
		return store.Fail(store.CodeInvalid, "the login is empty", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]
	if !ok {
		return notFound("the account")
	}
	if owner, taken := s.logins[login]; taken && owner != id {
		return store.Fail(store.CodeConflict, "the login is taken", nil)
	}
	delete(s.logins, a.Login)
	a.Login = login
	s.logins[login] = id
	return nil
}

// CreateSession implements [store.Sessions].
func (s *Store) CreateSession(_ context.Context, n store.Session) error {
	if n.AccountID == "" {
		return store.Fail(store.CodeInvalid, "the session needs an account ID", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.insert(n)
}

func (s *Store) insert(n store.Session) error {
	if _, ok := s.accounts[n.AccountID]; !ok {
		return notFound("the account of the session")
	}
	if _, taken := s.sessions[n.TokenHash]; taken {
		return store.Fail(store.CodeConflict, "the token hash is taken", nil)
	}
	s.sessions[n.TokenHash] = n
	return nil
}

// Session implements [store.Sessions].
func (s *Store) Session(_ context.Context, h store.TokenHash) (store.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.sessions[h]
	if !ok {
		return store.Session{}, notFound("the session")
	}
	return n, nil
}

// TouchSession implements [store.Sessions].
func (s *Store) TouchSession(_ context.Context, h store.TokenHash, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.sessions[h]
	if !ok {
		return notFound("the session")
	}
	n.LastSeenAt = at
	s.sessions[h] = n
	return nil
}

// ReplaceSession implements [store.Sessions].
func (s *Store) ReplaceSession(_ context.Context, old store.TokenHash, n store.Session) error {
	if n.AccountID == "" {
		return store.Fail(store.CodeInvalid, "the session needs an account ID", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.sessions[old]
	if !ok {
		return notFound("the session")
	}
	delete(s.sessions, old)
	if err := s.insert(n); err != nil {
		s.sessions[old] = prev
		return err
	}
	return nil
}

// DeleteSession implements [store.Sessions].
func (s *Store) DeleteSession(_ context.Context, h store.TokenHash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, h)
	return nil
}

func (s *Store) deleteWhere(match func(store.Session) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for h, v := range s.sessions {
		if match(v) {
			delete(s.sessions, h)
			n++
		}
	}
	return n
}

// DeleteAccountSessions implements [store.Sessions].
func (s *Store) DeleteAccountSessions(_ context.Context, accountID string, keep ...store.TokenHash) (int, error) {
	return s.deleteWhere(func(v store.Session) bool {
		return v.AccountID == accountID && !slices.Contains(keep, v.TokenHash)
	}), nil
}

// DeleteAllSessions implements [store.Sessions].
func (s *Store) DeleteAllSessions(context.Context) (int, error) {
	return s.deleteWhere(func(store.Session) bool { return true }), nil
}

// DeleteSessionsBefore implements [store.Sessions].
func (s *Store) DeleteSessionsBefore(_ context.Context, idle, absolute time.Time) (int, error) {
	return s.deleteWhere(func(v store.Session) bool {
		return v.LastSeenAt.Before(idle) || v.AuthenticatedAt.Before(absolute)
	}), nil
}

// AccountSessions implements [store.Sessions].
func (s *Store) AccountSessions(_ context.Context, accountID string) ([]store.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Session
	for _, v := range s.sessions {
		if v.AccountID == accountID {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b store.Session) int {
		if c := a.AuthenticatedAt.Compare(b.AuthenticatedAt); c != 0 {
			return c
		}
		return slices.Compare(a.TokenHash[:], b.TokenHash[:])
	})
	return out, nil
}

// AttemptCount implements [store.Attempts].
func (s *Store) AttemptCount(_ context.Context, k store.AttemptKey) (store.AttemptCount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts[k], nil
}

// SetAttemptCount implements [store.Attempts].
func (s *Store) SetAttemptCount(_ context.Context, k store.AttemptKey, old, next store.AttemptCount) error {
	if next.Failures <= 0 {
		return store.Fail(store.CodeInvalid, "the new count is not positive", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.attempts[k]
	if cur.Failures != old.Failures || !cur.LastAt.Equal(old.LastAt) || cur.Locked != old.Locked {
		return store.Fail(store.CodeConflict, "the counter has changed", nil)
	}
	s.attempts[k] = next
	return nil
}

// ResetAttempts implements [store.Attempts].
func (s *Store) ResetAttempts(_ context.Context, k store.AttemptKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.attempts, k)
	return nil
}

// DeleteAttemptsBefore implements [store.Attempts].
func (s *Store) DeleteAttemptsBefore(_ context.Context, t time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, c := range s.attempts {
		if !c.Locked && c.LastAt.Before(t) {
			delete(s.attempts, k)
			n++
		}
	}
	return n, nil
}

// PutTOTP implements [store.Factors].
func (s *Store) PutTOTP(_ context.Context, t store.TOTP) error {
	if t.AccountID == "" || len(t.Secret) == 0 {
		return store.Fail(store.CodeInvalid, "the generator needs an account ID and a secret", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[t.AccountID]; !ok {
		return notFound("the account of the generator")
	}
	t.Secret = slices.Clone(t.Secret)
	s.totp[t.AccountID] = t
	return nil
}

// TOTP implements [store.Factors].
func (s *Store) TOTP(_ context.Context, accountID string) (store.TOTP, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.totp[accountID]
	if !ok {
		return store.TOTP{}, notFound("the generator")
	}
	t.Secret = slices.Clone(t.Secret)
	return t, nil
}

// DeleteTOTP implements [store.Factors].
func (s *Store) DeleteTOTP(_ context.Context, accountID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.totp, accountID)
	return nil
}

// UseTOTPStep implements [store.Factors].
func (s *Store) UseTOTPStep(_ context.Context, accountID string, step int64, confirm bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.totp[accountID]
	if !ok {
		return notFound("the generator")
	}
	if step <= t.LastStep {
		return store.Fail(store.CodeConflict, "a code of this period was already accepted", nil)
	}
	t.LastStep = step
	t.Confirmed = t.Confirmed || confirm
	s.totp[accountID] = t
	return nil
}

// ReplaceBackupCodes implements [store.Factors].
func (s *Store) ReplaceBackupCodes(_ context.Context, accountID string, codes []store.CodeHash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[accountID]; !ok {
		return notFound("the account of the backup codes")
	}
	set := map[store.CodeHash]bool{}
	for _, c := range codes {
		set[c] = true
	}
	s.codes[accountID] = set
	return nil
}

// UseBackupCode implements [store.Factors].
func (s *Store) UseBackupCode(_ context.Context, accountID string, code store.CodeHash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.codes[accountID][code] {
		return notFound("the backup code")
	}
	delete(s.codes[accountID], code)
	return nil
}

// CountBackupCodes implements [store.Factors].
func (s *Store) CountBackupCodes(_ context.Context, accountID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.codes[accountID]), nil
}

// PutResetToken implements [store.Resets].
func (s *Store) PutResetToken(_ context.Context, t store.ResetToken) error {
	if t.AccountID == "" {
		return store.Fail(store.CodeInvalid, "the token needs an account ID", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[t.AccountID]; !ok {
		return notFound("the account of the token")
	}
	if _, taken := s.resets[t.Hash]; taken {
		return store.Fail(store.CodeConflict, "the token hash is taken", nil)
	}
	s.resets[t.Hash] = t
	return nil
}

// ResetToken implements [store.Resets].
func (s *Store) ResetToken(_ context.Context, h store.TokenHash) (store.ResetToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.resets[h]
	if !ok {
		return store.ResetToken{}, notFound("the reset token")
	}
	return t, nil
}

// TakeResetToken implements [store.Resets].
func (s *Store) TakeResetToken(_ context.Context, h store.TokenHash) (store.ResetToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.resets[h]
	if !ok {
		return store.ResetToken{}, notFound("the reset token")
	}
	delete(s.resets, h)
	return t, nil
}

func (s *Store) deleteResets(match func(store.ResetToken) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for h, t := range s.resets {
		if match(t) {
			delete(s.resets, h)
			n++
		}
	}
	return n
}

// DeleteAccountResetTokens implements [store.Resets].
func (s *Store) DeleteAccountResetTokens(_ context.Context, accountID string) (int, error) {
	return s.deleteResets(func(t store.ResetToken) bool { return t.AccountID == accountID }), nil
}

// DeleteResetTokensBefore implements [store.Resets].
func (s *Store) DeleteResetTokensBefore(_ context.Context, at time.Time) (int, error) {
	return s.deleteResets(func(t store.ResetToken) bool { return t.ExpiresAt.Before(at) }), nil
}
