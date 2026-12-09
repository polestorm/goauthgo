// Package storetest checks an implementation of [store.Store] against the contract of the package store.
//
// The stores of this module pass it, and an application that writes its own store runs it in a test:
//
//	func TestStore(t *testing.T) {
//		storetest.Run(t, func(t *testing.T) store.Store { return newEmptyStore(t) })
//	}
package storetest

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/store"
)

// Run runs the conformance tests. It calls open once for every test; open returns a store that holds no accounts
// and no sessions.
func Run(t *testing.T, open func(t *testing.T) store.Store) {
	for _, c := range []struct {
		name string
		run  func(*testing.T, store.Store)
	}{
		{"Empty", testEmpty},
		{"Accounts", testAccounts},
		{"AccountConflicts", testAccountConflicts},
		{"Sessions", testSessions},
		{"SessionDeletes", testSessionDeletes},
		{"ReplaceSession", testReplaceSession},
		{"Attempts", testAttempts},
		{"Factors", testFactors},
		{"Resets", testResets},
		{"Concurrent", testConcurrent},
	} {
		t.Run(c.name, func(t *testing.T) { c.run(t, open(t)) })
	}
}

var ctx = context.Background()

// base to chwila z dokładnością do mikrosekundy: tyle musi zachować każdy magazyn.
var base = time.Date(2026, 12, 4, 10, 30, 15, 123456000, time.UTC)

func code(err error) store.Code {
	var e *store.Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return "not a *store.Error"
	}
	return ""
}

func want(t *testing.T, what string, err error, c store.Code) {
	t.Helper()
	if got := code(err); got != c {
		t.Errorf("%s: got %q (%v), want %q", what, got, err, c)
	}
}

func hash(n int) store.TokenHash {
	var h store.TokenHash
	h[0], h[1], h[31] = byte(n), byte(n>>8), 0xa5
	return h
}

func account(n int) store.Account {
	id := strconv.Itoa(n)
	return store.Account{ID: "account-" + id, Login: "user" + id + "@example.org", State: store.StateActive, CreatedAt: base}
}

func mustCreate(t *testing.T, s store.Store, n int) store.Account {
	t.Helper()
	a := account(n)
	if err := s.CreateAccount(ctx, a); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	return a
}

func sameAccount(a, b store.Account) bool {
	return a.ID == b.ID && a.Login == b.Login && a.PasswordHash == b.PasswordHash && a.State == b.State &&
		a.MustChangePassword == b.MustChangePassword && a.CreatedAt.Equal(b.CreatedAt) &&
		a.PasswordChangedAt.Equal(b.PasswordChangedAt) && a.PasswordChangedAt.IsZero() == b.PasswordChangedAt.IsZero()
}

func sameSession(a, b store.Session) bool {
	return a.TokenHash == b.TokenHash && a.AccountID == b.AccountID && a.Method == b.Method && a.Address == b.Address &&
		a.AuthenticatedAt.Equal(b.AuthenticatedAt) && a.LastSeenAt.Equal(b.LastSeenAt)
}

// Nowy magazyn nie ma żadnego konta ani sesji: biblioteka nie tworzy kont domyślnych.
func testEmpty(t *testing.T, s store.Store) {
	for _, login := range []string{"admin", "root", "sa", "administrator", "admin@example.org", ""} {
		_, err := s.AccountByLogin(ctx, login)
		want(t, "AccountByLogin "+login, err, store.CodeNotFound)
		_, err = s.Account(ctx, login)
		want(t, "Account "+login, err, store.CodeNotFound)
	}
	if n, err := s.DeleteAllSessions(ctx); n != 0 || err != nil {
		t.Errorf("DeleteAllSessions on an empty store: %d, %v", n, err)
	}
}

func testAccounts(t *testing.T, s store.Store) {
	a := mustCreate(t, s, 1)
	got, err := s.Account(ctx, a.ID)
	if err != nil || !sameAccount(got, a) {
		t.Fatalf("Account: %+v, %v", got, err)
	}
	if !got.PasswordChangedAt.IsZero() {
		t.Error("PasswordChangedAt of an account without a password is not the zero time")
	}
	got, err = s.AccountByLogin(ctx, a.Login)
	if err != nil || !sameAccount(got, a) {
		t.Fatalf("AccountByLogin: %+v, %v", got, err)
	}
	// login jest porównywany dokładnie: normalizacja należy do biblioteki, nie do magazynu
	_, err = s.AccountByLogin(ctx, "USER1@example.org")
	want(t, "AccountByLogin with another case", err, store.CodeNotFound)

	a.PasswordHash, a.MustChangePassword, a.PasswordChangedAt = "$argon2id$v=19$m=32,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA", true, base.Add(time.Hour)
	want(t, "SetPassword", s.SetPassword(ctx, a.ID, a.PasswordHash, true, a.PasswordChangedAt), "")
	a.State = store.StateLocked
	want(t, "SetAccountState", s.SetAccountState(ctx, a.ID, store.StateLocked), "")
	a.Login = "renamed@example.org"
	want(t, "SetLogin", s.SetLogin(ctx, a.ID, a.Login), "")
	want(t, "SetLogin to the same login", s.SetLogin(ctx, a.ID, a.Login), "")
	got, err = s.Account(ctx, a.ID)
	if err != nil || !sameAccount(got, a) {
		t.Errorf("after the changes: %+v, %v; want %+v", got, err, a)
	}
	_, err = s.AccountByLogin(ctx, "user1@example.org")
	want(t, "the old login", err, store.CodeNotFound)
	if got, err = s.AccountByLogin(ctx, a.Login); err != nil || got.ID != a.ID {
		t.Errorf("the new login: %+v, %v", got, err)
	}
	want(t, "SetPassword clears the flag", s.SetPassword(ctx, a.ID, "", false, base.Add(2*time.Hour)), "")
	if got, _ = s.Account(ctx, a.ID); got.PasswordHash != "" || got.MustChangePassword {
		t.Errorf("after clearing: %+v", got)
	}

	want(t, "SetPassword of a missing account", s.SetPassword(ctx, "missing", "x", false, base), store.CodeNotFound)
	want(t, "SetAccountState of a missing account", s.SetAccountState(ctx, "missing", store.StateActive), store.CodeNotFound)
	want(t, "SetLogin of a missing account", s.SetLogin(ctx, "missing", "x@example.org"), store.CodeNotFound)
	want(t, "an undefined state", s.SetAccountState(ctx, a.ID, "deleted"), store.CodeInvalid)
	want(t, "an empty login", s.SetLogin(ctx, a.ID, ""), store.CodeInvalid)
}

func testAccountConflicts(t *testing.T, s store.Store) {
	a, b := mustCreate(t, s, 1), mustCreate(t, s, 2)
	dup := account(3)
	dup.ID = a.ID
	want(t, "a taken ID", s.CreateAccount(ctx, dup), store.CodeConflict)
	dup = account(3)
	dup.Login = a.Login
	want(t, "a taken login", s.CreateAccount(ctx, dup), store.CodeConflict)
	want(t, "SetLogin to a taken login", s.SetLogin(ctx, b.ID, a.Login), store.CodeConflict)
	// login konta zamkniętego pozostaje zajęty
	want(t, "disable", s.SetAccountState(ctx, a.ID, store.StateDisabled), "")
	want(t, "the login of a disabled account", s.CreateAccount(ctx, dup), store.CodeConflict)
	want(t, "SetLogin to the login of a disabled account", s.SetLogin(ctx, b.ID, a.Login), store.CodeConflict)
	if got, err := s.Account(ctx, b.ID); err != nil || got.Login != b.Login {
		t.Errorf("a refused SetLogin changed the account: %+v, %v", got, err)
	}
	for name, bad := range map[string]store.Account{
		"an empty ID":        {Login: "x@example.org", State: store.StateActive, CreatedAt: base},
		"an empty login":     {ID: "account-x", State: store.StateActive, CreatedAt: base},
		"an undefined state": {ID: "account-x", Login: "x@example.org", State: "deleted", CreatedAt: base},
		"no state":           {ID: "account-x", Login: "x@example.org", CreatedAt: base},
	} {
		want(t, name, s.CreateAccount(ctx, bad), store.CodeInvalid)
	}
	_, err := s.Account(ctx, "account-x")
	want(t, "a refused account was not stored", err, store.CodeNotFound)
}

func session(a store.Account, n int, at time.Time) store.Session {
	return store.Session{TokenHash: hash(n), AccountID: a.ID, AuthenticatedAt: at, LastSeenAt: at, Method: "password", Address: "192.0.2.7"}
}

func testSessions(t *testing.T, s store.Store) {
	a := mustCreate(t, s, 1)
	n := session(a, 1, base)
	want(t, "CreateSession", s.CreateSession(ctx, n), "")
	got, err := s.Session(ctx, n.TokenHash)
	if err != nil || !sameSession(got, n) {
		t.Fatalf("Session: %+v, %v", got, err)
	}
	want(t, "a taken token hash", s.CreateSession(ctx, n), store.CodeConflict)
	orphan := n
	orphan.TokenHash, orphan.AccountID = hash(2), "missing"
	want(t, "a session of a missing account", s.CreateSession(ctx, orphan), store.CodeNotFound)
	orphan.AccountID = ""
	want(t, "a session without an account", s.CreateSession(ctx, orphan), store.CodeInvalid)
	_, err = s.Session(ctx, hash(2))
	want(t, "a refused session was not stored", err, store.CodeNotFound)

	n.LastSeenAt = base.Add(90 * time.Second)
	want(t, "TouchSession", s.TouchSession(ctx, n.TokenHash, n.LastSeenAt), "")
	if got, err = s.Session(ctx, n.TokenHash); err != nil || !sameSession(got, n) {
		t.Errorf("after TouchSession: %+v, %v", got, err)
	}
	want(t, "TouchSession of a missing session", s.TouchSession(ctx, hash(9), base), store.CodeNotFound)

	want(t, "DeleteSession", s.DeleteSession(ctx, n.TokenHash), "")
	_, err = s.Session(ctx, n.TokenHash)
	want(t, "a deleted session", err, store.CodeNotFound)
	want(t, "DeleteSession twice", s.DeleteSession(ctx, n.TokenHash), "")
	want(t, "TouchSession after DeleteSession", s.TouchSession(ctx, n.TokenHash, base), store.CodeNotFound)
}

func testSessionDeletes(t *testing.T, s store.Store) {
	a, b := mustCreate(t, s, 1), mustCreate(t, s, 2)
	// konto a: sesje 1, 2, 3 uwierzytelnione co godzinę; konto b: sesja 4
	for i := 1; i <= 3; i++ {
		want(t, "CreateSession", s.CreateSession(ctx, session(a, i, base.Add(time.Duration(3-i)*time.Hour))), "")
	}
	want(t, "CreateSession", s.CreateSession(ctx, session(b, 4, base)), "")
	list, err := s.AccountSessions(ctx, a.ID)
	if err != nil || len(list) != 3 || list[0].TokenHash != hash(3) || list[1].TokenHash != hash(2) || list[2].TokenHash != hash(1) {
		t.Fatalf("AccountSessions, oldest authentication first: %+v, %v", list, err)
	}
	if list, err = s.AccountSessions(ctx, "missing"); err != nil || len(list) != 0 {
		t.Errorf("AccountSessions of a missing account: %+v, %v", list, err)
	}

	// wszystkie poza bieżącą
	if n, err := s.DeleteAccountSessions(ctx, a.ID, hash(2)); n != 2 || err != nil {
		t.Errorf("DeleteAccountSessions keeping one: %d, %v", n, err)
	}
	if list, _ = s.AccountSessions(ctx, a.ID); len(list) != 1 || list[0].TokenHash != hash(2) {
		t.Errorf("the kept session: %+v", list)
	}
	if _, err = s.Session(ctx, hash(4)); err != nil {
		t.Errorf("the session of another account: %v", err)
	}
	// hasz sesji innego konta na liście zachowywanych niczego nie zmienia
	if n, err := s.DeleteAccountSessions(ctx, a.ID, hash(4)); n != 1 || err != nil {
		t.Errorf("DeleteAccountSessions: %d, %v", n, err)
	}
	if n, err := s.DeleteAccountSessions(ctx, a.ID); n != 0 || err != nil {
		t.Errorf("DeleteAccountSessions with nothing left: %d, %v", n, err)
	}

	// sprzątanie: sesja 5 bezczynna, sesja 6 za stara, sesja 7 świeża; granice są wyłączne
	idle, old, fresh := session(a, 5, base), session(a, 6, base.Add(-10*time.Hour)), session(a, 7, base)
	old.LastSeenAt = base.Add(time.Hour)
	fresh.LastSeenAt = base.Add(time.Hour)
	for _, n := range []store.Session{idle, old, fresh} {
		want(t, "CreateSession", s.CreateSession(ctx, n), "")
	}
	want(t, "touch 4", s.TouchSession(ctx, hash(4), base.Add(time.Hour)), "")
	if n, err := s.DeleteSessionsBefore(ctx, base, base.Add(-10*time.Hour)); n != 0 || err != nil {
		t.Errorf("DeleteSessionsBefore at the exact times: %d, %v", n, err)
	}
	if n, err := s.DeleteSessionsBefore(ctx, base.Add(time.Microsecond), base.Add(-10*time.Hour+time.Microsecond)); n != 2 || err != nil {
		t.Errorf("DeleteSessionsBefore: %d, %v", n, err)
	}
	if _, err = s.Session(ctx, hash(7)); err != nil {
		t.Errorf("the fresh session: %v", err)
	}
	if n, err := s.DeleteAllSessions(ctx); n != 2 || err != nil {
		t.Errorf("DeleteAllSessions: %d, %v", n, err)
	}
	// konta zostają
	if _, err = s.Account(ctx, a.ID); err != nil {
		t.Errorf("the account after its sessions were deleted: %v", err)
	}
}

func testReplaceSession(t *testing.T, s store.Store) {
	a := mustCreate(t, s, 1)
	old := session(a, 1, base)
	want(t, "CreateSession", s.CreateSession(ctx, old), "")
	next := session(a, 2, base.Add(time.Hour))
	next.Method = "password+totp"
	want(t, "ReplaceSession", s.ReplaceSession(ctx, old.TokenHash, next), "")
	_, err := s.Session(ctx, old.TokenHash)
	want(t, "the replaced session", err, store.CodeNotFound)
	if got, err := s.Session(ctx, next.TokenHash); err != nil || !sameSession(got, next) {
		t.Errorf("the new session: %+v, %v", got, err)
	}
	// stary token nie działa drugi raz i niczego nie zapisuje
	third := session(a, 3, base)
	want(t, "ReplaceSession of a session that is gone", s.ReplaceSession(ctx, old.TokenHash, third), store.CodeNotFound)
	_, err = s.Session(ctx, third.TokenHash)
	want(t, "nothing stored by a refused replacement", err, store.CodeNotFound)
	// zamiana na zajęty hasz: odmowa, a stara sesja zostaje
	want(t, "CreateSession", s.CreateSession(ctx, third), "")
	clash := session(a, 3, base)
	want(t, "ReplaceSession onto a taken hash", s.ReplaceSession(ctx, next.TokenHash, clash), store.CodeConflict)
	if _, err = s.Session(ctx, next.TokenHash); err != nil {
		t.Errorf("the session survives a refused replacement: %v", err)
	}
	if list, _ := s.AccountSessions(ctx, a.ID); len(list) != 2 {
		t.Errorf("%d sessions, want 2", len(list))
	}
}

func testResets(t *testing.T, s store.Store) {
	a, b := mustCreate(t, s, 1), mustCreate(t, s, 2)
	tok := store.ResetToken{Hash: hash(1), AccountID: a.ID, ExpiresAt: base.Add(30 * time.Minute)}
	_, err := s.ResetToken(ctx, tok.Hash)
	want(t, "a token that was never issued", err, store.CodeNotFound)
	want(t, "PutResetToken", s.PutResetToken(ctx, tok), "")
	want(t, "a taken hash", s.PutResetToken(ctx, tok), store.CodeConflict)
	want(t, "a token of a missing account", s.PutResetToken(ctx, store.ResetToken{Hash: hash(2), AccountID: "missing", ExpiresAt: base}), store.CodeNotFound)
	want(t, "a token without an account", s.PutResetToken(ctx, store.ResetToken{Hash: hash(2), ExpiresAt: base}), store.CodeInvalid)
	// odczyt nie zużywa tokenu; wzięcie zużywa go dokładnie raz
	for i := 0; i < 2; i++ {
		if got, err := s.ResetToken(ctx, tok.Hash); err != nil || got.AccountID != a.ID || !got.ExpiresAt.Equal(tok.ExpiresAt) || got.Hash != tok.Hash {
			t.Fatalf("ResetToken: %+v, %v", got, err)
		}
	}
	if got, err := s.TakeResetToken(ctx, tok.Hash); err != nil || got.AccountID != a.ID || !got.ExpiresAt.Equal(tok.ExpiresAt) {
		t.Fatalf("TakeResetToken: %+v, %v", got, err)
	}
	_, err = s.TakeResetToken(ctx, tok.Hash)
	want(t, "taking a token twice", err, store.CodeNotFound)
	_, err = s.ResetToken(ctx, tok.Hash)
	want(t, "reading a used token", err, store.CodeNotFound)

	// tokeny konta a: 3 i 4; konta b: 5 (wygasły) i 6
	for n, tk := range map[int]store.ResetToken{
		3: {AccountID: a.ID, ExpiresAt: base.Add(time.Hour)}, 4: {AccountID: a.ID, ExpiresAt: base.Add(2 * time.Hour)},
		5: {AccountID: b.ID, ExpiresAt: base.Add(-time.Hour)}, 6: {AccountID: b.ID, ExpiresAt: base},
	} {
		tk.Hash = hash(n)
		want(t, "PutResetToken", s.PutResetToken(ctx, tk), "")
	}
	if n, err := s.DeleteResetTokensBefore(ctx, base); n != 1 || err != nil {
		t.Errorf("DeleteResetTokensBefore: %d, %v", n, err)
	}
	if n, err := s.DeleteAccountResetTokens(ctx, a.ID); n != 2 || err != nil {
		t.Errorf("DeleteAccountResetTokens: %d, %v", n, err)
	}
	if _, err = s.ResetToken(ctx, hash(6)); err != nil {
		t.Errorf("the token of another account: %v", err)
	}
	if n, err := s.DeleteAccountResetTokens(ctx, a.ID); n != 0 || err != nil {
		t.Errorf("DeleteAccountResetTokens with nothing left: %d, %v", n, err)
	}
}

func codeHash(n int) store.CodeHash {
	var h store.CodeHash
	h[0], h[31] = byte(n), 0x3c
	return h
}

func testFactors(t *testing.T, s store.Store) {
	a, b := mustCreate(t, s, 1), mustCreate(t, s, 2)
	_, err := s.TOTP(ctx, a.ID)
	want(t, "an account without a generator", err, store.CodeNotFound)
	want(t, "UseTOTPStep without a generator", s.UseTOTPStep(ctx, a.ID, 5, false), store.CodeNotFound)
	gen := store.TOTP{AccountID: a.ID, Secret: []byte{1, 2, 3, 0, 255}, Algorithm: "SHA1", Digits: 6, Period: 30, CreatedAt: base}
	want(t, "PutTOTP", s.PutTOTP(ctx, gen), "")
	same := func(got store.TOTP, w store.TOTP) bool {
		return got.AccountID == w.AccountID && string(got.Secret) == string(w.Secret) && got.Algorithm == w.Algorithm &&
			got.Digits == w.Digits && got.Period == w.Period && got.Confirmed == w.Confirmed && got.LastStep == w.LastStep &&
			got.CreatedAt.Equal(w.CreatedAt)
	}
	if got, err := s.TOTP(ctx, a.ID); err != nil || !same(got, gen) {
		t.Fatalf("TOTP: %+v, %v", got, err)
	}
	missing := gen
	missing.AccountID = "missing"
	want(t, "a generator of a missing account", s.PutTOTP(ctx, missing), store.CodeNotFound)
	want(t, "a generator without an account", s.PutTOTP(ctx, store.TOTP{Secret: []byte{1}}), store.CodeInvalid)
	want(t, "a generator without a secret", s.PutTOTP(ctx, store.TOTP{AccountID: a.ID}), store.CodeInvalid)

	// kod okresu jest przyjmowany raz; wcześniejszy i ten sam okres są odrzucane; potwierdzenie zostaje
	want(t, "the first code", s.UseTOTPStep(ctx, a.ID, 100, true), "")
	want(t, "the same period again", s.UseTOTPStep(ctx, a.ID, 100, false), store.CodeConflict)
	want(t, "an earlier period", s.UseTOTPStep(ctx, a.ID, 99, false), store.CodeConflict)
	want(t, "a later period", s.UseTOTPStep(ctx, a.ID, 101, false), "")
	gen.Confirmed, gen.LastStep = true, 101
	if got, err := s.TOTP(ctx, a.ID); err != nil || !same(got, gen) {
		t.Errorf("after two codes: %+v, %v", got, err)
	}
	// nowy generator zastępuje stary w całości
	next := store.TOTP{AccountID: a.ID, Secret: []byte{9}, Algorithm: "SHA256", Digits: 8, Period: 60, CreatedAt: base.Add(time.Hour)}
	want(t, "replacing the generator", s.PutTOTP(ctx, next), "")
	if got, err := s.TOTP(ctx, a.ID); err != nil || !same(got, next) {
		t.Errorf("the replaced generator: %+v, %v", got, err)
	}
	_, err = s.TOTP(ctx, b.ID)
	want(t, "the generator of another account", err, store.CodeNotFound)
	want(t, "DeleteTOTP", s.DeleteTOTP(ctx, a.ID), "")
	want(t, "DeleteTOTP twice", s.DeleteTOTP(ctx, a.ID), "")
	_, err = s.TOTP(ctx, a.ID)
	want(t, "a deleted generator", err, store.CodeNotFound)

	// kody zapasowe: każdy działa raz i tylko na swoim koncie
	if n, err := s.CountBackupCodes(ctx, a.ID); n != 0 || err != nil {
		t.Errorf("CountBackupCodes of an account without codes: %d, %v", n, err)
	}
	want(t, "a code that was never issued", s.UseBackupCode(ctx, a.ID, codeHash(1)), store.CodeNotFound)
	want(t, "ReplaceBackupCodes", s.ReplaceBackupCodes(ctx, a.ID, []store.CodeHash{codeHash(1), codeHash(2), codeHash(3)}), "")
	want(t, "codes of a missing account", s.ReplaceBackupCodes(ctx, "missing", []store.CodeHash{codeHash(1)}), store.CodeNotFound)
	want(t, "the code of another account", s.UseBackupCode(ctx, b.ID, codeHash(1)), store.CodeNotFound)
	want(t, "UseBackupCode", s.UseBackupCode(ctx, a.ID, codeHash(2)), "")
	want(t, "the same code again", s.UseBackupCode(ctx, a.ID, codeHash(2)), store.CodeNotFound)
	if n, err := s.CountBackupCodes(ctx, a.ID); n != 2 || err != nil {
		t.Errorf("CountBackupCodes after one use: %d, %v", n, err)
	}
	// nowy zestaw unieważnia stary
	want(t, "a new set", s.ReplaceBackupCodes(ctx, a.ID, []store.CodeHash{codeHash(7), codeHash(8)}), "")
	want(t, "a code of the old set", s.UseBackupCode(ctx, a.ID, codeHash(1)), store.CodeNotFound)
	want(t, "a code of the new set", s.UseBackupCode(ctx, a.ID, codeHash(7)), "")
	want(t, "removing all codes", s.ReplaceBackupCodes(ctx, a.ID, nil), "")
	if n, _ := s.CountBackupCodes(ctx, a.ID); n != 0 {
		t.Errorf("%d codes after removing all", n)
	}
}

func attemptKey(n int) store.AttemptKey {
	var k store.AttemptKey
	k[0], k[31] = byte(n), 0x5a
	return k
}

func testAttempts(t *testing.T, s store.Store) {
	k := attemptKey(1)
	zero := store.AttemptCount{}
	if c, err := s.AttemptCount(ctx, k); err != nil || c.Failures != 0 || !c.LastAt.IsZero() {
		t.Fatalf("a counter that does not exist: %+v, %v", c, err)
	}
	one := store.AttemptCount{Failures: 1, LastAt: base}
	want(t, "the first count", s.SetAttemptCount(ctx, k, zero, one), "")
	if c, err := s.AttemptCount(ctx, k); err != nil || c.Failures != 1 || !c.LastAt.Equal(base) {
		t.Fatalf("after the first count: %+v, %v", c, err)
	}
	want(t, "a second first count", s.SetAttemptCount(ctx, k, zero, one), store.CodeConflict)
	two := store.AttemptCount{Failures: 2, LastAt: base.Add(time.Minute)}
	want(t, "the second count", s.SetAttemptCount(ctx, k, one, two), "")
	// stary stan nie pasuje: ani po liczbie, ani po czasie
	want(t, "a stale count", s.SetAttemptCount(ctx, k, one, store.AttemptCount{Failures: 2, LastAt: base}), store.CodeConflict)
	want(t, "a stale time", s.SetAttemptCount(ctx, k, store.AttemptCount{Failures: 2, LastAt: base}, store.AttemptCount{Failures: 3, LastAt: base}), store.CodeConflict)
	if c, _ := s.AttemptCount(ctx, k); c.Failures != 2 || !c.LastAt.Equal(two.LastAt) {
		t.Errorf("a refused change altered the counter: %+v", c)
	}
	want(t, "a count of zero", s.SetAttemptCount(ctx, k, two, zero), store.CodeInvalid)
	want(t, "a negative count", s.SetAttemptCount(ctx, k, two, store.AttemptCount{Failures: -1, LastAt: base}), store.CodeInvalid)
	// licznik można też zmniejszyć albo zacząć od nowa jedną zamianą
	want(t, "starting anew", s.SetAttemptCount(ctx, k, two, store.AttemptCount{Failures: 1, LastAt: base.Add(time.Hour)}), "")

	other := attemptKey(2)
	want(t, "another counter", s.SetAttemptCount(ctx, other, zero, one), "")
	want(t, "ResetAttempts", s.ResetAttempts(ctx, k), "")
	want(t, "ResetAttempts twice", s.ResetAttempts(ctx, k), "")
	if c, err := s.AttemptCount(ctx, k); err != nil || c.Failures != 0 {
		t.Errorf("after ResetAttempts: %+v, %v", c, err)
	}
	if c, _ := s.AttemptCount(ctx, other); c.Failures != 1 {
		t.Errorf("ResetAttempts touched another counter: %+v", c)
	}
	want(t, "counting again after a reset", s.SetAttemptCount(ctx, k, zero, store.AttemptCount{Failures: 1, LastAt: base.Add(2 * time.Hour)}), "")

	// licznik zablokowany: znacznik wraca przy odczycie, należy do porównywanego stanu i chroni przed sprzątaniem
	locked := attemptKey(3)
	full := store.AttemptCount{Failures: 100, LastAt: base.Add(-24 * time.Hour), Locked: true}
	want(t, "a locked counter", s.SetAttemptCount(ctx, locked, zero, full), "")
	if c, err := s.AttemptCount(ctx, locked); err != nil || !c.Locked || c.Failures != 100 {
		t.Errorf("the locked counter: %+v, %v", c, err)
	}
	unlocked := full
	unlocked.Locked = false
	want(t, "a stale lock flag", s.SetAttemptCount(ctx, locked, unlocked, store.AttemptCount{Failures: 1, LastAt: base}), store.CodeConflict)

	// sprzątanie: granica jest wyłączna
	if n, err := s.DeleteAttemptsBefore(ctx, base); n != 0 || err != nil {
		t.Errorf("DeleteAttemptsBefore at the exact time: %d, %v", n, err)
	}
	if n, err := s.DeleteAttemptsBefore(ctx, base.Add(time.Microsecond)); n != 1 || err != nil {
		t.Errorf("DeleteAttemptsBefore: %d, %v", n, err)
	}
	if c, _ := s.AttemptCount(ctx, k); c.Failures != 1 {
		t.Errorf("the fresh counter after cleaning: %+v", c)
	}
	if c, _ := s.AttemptCount(ctx, locked); !c.Locked {
		t.Errorf("cleaning removed a locked counter: %+v", c)
	}
	want(t, "ResetAttempts of a locked counter", s.ResetAttempts(ctx, locked), "")
	if c, _ := s.AttemptCount(ctx, locked); c.Failures != 0 || c.Locked {
		t.Errorf("after the reset of a locked counter: %+v", c)
	}
}

// Operacje są atomowe także przy równoczesnych wywołaniach: jeden login dostaje jedno konto, jedna sesja jedną
// zamianę.
func testConcurrent(t *testing.T, s store.Store) {
	const workers = 16
	race := func(op func(i int) error) (ok int, codes map[store.Code]int) {
		codes = map[store.Code]int{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				err := op(i)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					ok++
				} else {
					codes[code(err)]++
				}
			}()
		}
		close(start)
		wg.Wait()
		return ok, codes
	}

	ok, codes := race(func(i int) error {
		a := account(100 + i)
		a.Login = "shared@example.org"
		return s.CreateAccount(ctx, a)
	})
	if ok != 1 || codes[store.CodeConflict] != workers-1 {
		t.Errorf("CreateAccount with one login: %d succeeded, refusals %v", ok, codes)
	}

	a, b := mustCreate(t, s, 1), mustCreate(t, s, 2)
	_ = b
	ok, codes = race(func(i int) error { return s.SetLogin(ctx, account(100+i).ID, "wanted@example.org") })
	if ok > 1 || ok+codes[store.CodeConflict]+codes[store.CodeNotFound] != workers {
		t.Errorf("SetLogin to one login: %d succeeded, refusals %v", ok, codes)
	}

	want(t, "CreateSession", s.CreateSession(ctx, session(a, 1, base)), "")
	ok, codes = race(func(i int) error { return s.ReplaceSession(ctx, hash(1), session(a, 10+i, base)) })
	if ok != 1 || codes[store.CodeNotFound] != workers-1 {
		t.Errorf("ReplaceSession of one session: %d succeeded, refusals %v", ok, codes)
	}
	if list, err := s.AccountSessions(ctx, a.ID); err != nil || len(list) != 1 {
		t.Errorf("after the race: %d sessions, %v", len(list), err)
	}

	// kod TOTP jednego okresu i jeden kod zapasowy: przy równoczesnych użyciach przyjęty jest dokładnie raz
	want(t, "PutTOTP", s.PutTOTP(ctx, store.TOTP{AccountID: a.ID, Secret: []byte{1}, Algorithm: "SHA1", Digits: 6, Period: 30, CreatedAt: base}), "")
	ok, codes = race(func(int) error { return s.UseTOTPStep(ctx, a.ID, 500, false) })
	if ok != 1 || codes[store.CodeConflict] != workers-1 {
		t.Errorf("UseTOTPStep with one period: %d succeeded, refusals %v", ok, codes)
	}
	want(t, "ReplaceBackupCodes", s.ReplaceBackupCodes(ctx, a.ID, []store.CodeHash{codeHash(1)}), "")
	ok, codes = race(func(int) error { return s.UseBackupCode(ctx, a.ID, codeHash(1)) })
	if ok != 1 || codes[store.CodeNotFound] != workers-1 {
		t.Errorf("UseBackupCode with one code: %d succeeded, refusals %v", ok, codes)
	}

	want(t, "PutResetToken", s.PutResetToken(ctx, store.ResetToken{Hash: hash(90), AccountID: a.ID, ExpiresAt: base}), "")
	ok, codes = race(func(int) error { _, err := s.TakeResetToken(ctx, hash(90)); return err })
	if ok != 1 || codes[store.CodeNotFound] != workers-1 {
		t.Errorf("TakeResetToken of one token: %d succeeded, refusals %v", ok, codes)
	}

	// licznik prób: z tych, którzy odczytali ten sam stan, zmienia go dokładnie jeden, i tak dziesięć razy
	k := attemptKey(7)
	for round := 1; round <= 10; round++ {
		cur, err := s.AttemptCount(ctx, k)
		if err != nil || cur.Failures != round-1 {
			t.Fatalf("round %d: %+v, %v", round, cur, err)
		}
		next := store.AttemptCount{Failures: round, LastAt: base.Add(time.Duration(round) * time.Second)}
		ok, codes = race(func(int) error { return s.SetAttemptCount(ctx, k, cur, next) })
		if ok != 1 || codes[store.CodeConflict] != workers-1 {
			t.Errorf("SetAttemptCount, round %d: %d succeeded, refusals %v", round, ok, codes)
		}
	}
}
