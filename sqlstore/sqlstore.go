// Package sqlstore keeps accounts and sessions in PostgreSQL through database/sql.
//
// The application opens the database with the driver of its choice and hands the handle over, so this package
// opens no connections and the module needs no driver:
//
//	db, err := sql.Open("pgx", dsn)
//	s := sqlstore.New(db)
//	err = s.Migrate(ctx) // creates or updates the tables goauthgo_*
//
// The package is tested with PostgreSQL 16, 17 and 18 and the driver github.com/jackc/pgx/v5/stdlib. The driver
// must report the SQLSTATE of an error through a method SQLState() string, as pgx and lib/pq do; with a driver
// that does not, a taken login is reported as [store.CodeFailure] instead of [store.CodeConflict].
//
// The tables hold no clear-text secret: passwords are PHC strings and sessions are stored under the SHA-256 hash
// of their token. The layout of the tables is a data format; it changes only through a new migration.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/polestorm/goauthgo/store"
)

// Store is a [store.Store] in a PostgreSQL database. It is safe for concurrent use.
type Store struct {
	db *sql.DB
}

var _ store.Store = (*Store)(nil)

// New returns a Store that uses db. Call [Store.Migrate] before the first use.
func New(db *sql.DB) *Store {
	return &Store{db: db}
}

// advisoryKey to klucz blokady doradczej, która szereguje równoczesne migracje (dowolna stała liczba).
const advisoryKey = 0x676f61757468 // „goauth”

// Migrate brings the tables to the current version of the schema: it creates them in an empty database and
// applies the missing migrations in an older one, all in one transaction. It is safe to call at every start of
// the application and from several instances at once. It never creates an account.
func (s *Store) Migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(advisoryKey)); err != nil {
		return failure(err)
	}
	if _, err := tx.ExecContext(ctx, schemaTable); err != nil {
		return failure(err)
	}
	var have int
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(version), 0) FROM goauthgo_schema`).Scan(&have); err != nil {
		return failure(err)
	}
	if have > len(migrations) {
		return store.Fail(store.CodeFailure, "the database has a newer schema than this version of the library", nil)
	}
	for v := have + 1; v <= len(migrations); v++ {
		if _, err := tx.ExecContext(ctx, migrations[v-1]); err != nil {
			return failure(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO goauthgo_schema (version) VALUES ($1)`, v); err != nil {
			return failure(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return failure(err)
	}
	return nil
}

func failure(err error) error {
	return store.Fail(store.CodeFailure, "the database operation failed", err)
}

func notFound(what string) error { return store.Fail(store.CodeNotFound, what+" does not exist", nil) }

// Kody SQLSTATE PostgreSQL: naruszenie klucza obcego i naruszenie unikalności.
const (
	foreignKeyViolation = "23503"
	uniqueViolation     = "23505"
)

func sqlState(err error) string {
	var e interface{ SQLState() string }
	if errors.As(err, &e) {
		return e.SQLState()
	}
	return ""
}

// affected zamienia wynik polecenia na błąd magazynu: zero zmienionych wierszy to brak rekordu.
func affected(res sql.Result, err error, what string) error {
	if err != nil {
		return failure(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return failure(err)
	}
	if n == 0 {
		return notFound(what)
	}
	return nil
}

func count(res sql.Result, err error) (int, error) {
	if err != nil {
		return 0, failure(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, failure(err)
	}
	return int(n), nil
}

// CreateAccount implements [store.Accounts].
func (s *Store) CreateAccount(ctx context.Context, a store.Account) error {
	if a.ID == "" || a.Login == "" || !a.State.Valid() {
		return store.Fail(store.CodeInvalid, "the account needs an ID, a login and a defined state", nil)
	}
	var changed sql.NullTime
	if !a.PasswordChangedAt.IsZero() {
		changed = sql.NullTime{Time: a.PasswordChangedAt.UTC(), Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO goauthgo_accounts
		(id, login, password_hash, state, must_change_password, created_at, password_changed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`,
		a.ID, a.Login, a.PasswordHash, string(a.State), a.MustChangePassword, a.CreatedAt.UTC(), changed)
	if err != nil {
		if sqlState(err) == uniqueViolation {
			return store.Fail(store.CodeConflict, "the account ID or the login is taken", nil)
		}
		return failure(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return failure(err)
	} else if n == 0 {
		return store.Fail(store.CodeConflict, "the account ID or the login is taken", nil)
	}
	return nil
}

const accountColumns = `id, login, password_hash, state, must_change_password, created_at, password_changed_at`

func (s *Store) account(ctx context.Context, where, arg string) (store.Account, error) {
	var a store.Account
	var state string
	var changed sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT `+accountColumns+` FROM goauthgo_accounts WHERE `+where+` = $1`, arg).
		Scan(&a.ID, &a.Login, &a.PasswordHash, &state, &a.MustChangePassword, &a.CreatedAt, &changed)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Account{}, notFound("the account")
	}
	if err != nil {
		return store.Account{}, failure(err)
	}
	a.State = store.AccountState(state)
	if changed.Valid {
		a.PasswordChangedAt = changed.Time
	}
	return a, nil
}

// Account implements [store.Accounts].
func (s *Store) Account(ctx context.Context, id string) (store.Account, error) {
	return s.account(ctx, "id", id)
}

// AccountByLogin implements [store.Accounts].
func (s *Store) AccountByLogin(ctx context.Context, login string) (store.Account, error) {
	return s.account(ctx, "login", login)
}

// SetPassword implements [store.Accounts].
func (s *Store) SetPassword(ctx context.Context, id, hash string, mustChange bool, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE goauthgo_accounts
		SET password_hash = $2, must_change_password = $3, password_changed_at = $4 WHERE id = $1`,
		id, hash, mustChange, at.UTC())
	return affected(res, err, "the account")
}

// SetAccountState implements [store.Accounts].
func (s *Store) SetAccountState(ctx context.Context, id string, state store.AccountState) error {
	if !state.Valid() {
		return store.Fail(store.CodeInvalid, "the state is not a defined one", nil)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE goauthgo_accounts SET state = $2 WHERE id = $1`, id, string(state))
	return affected(res, err, "the account")
}

// SetLogin implements [store.Accounts].
func (s *Store) SetLogin(ctx context.Context, id, login string) error {
	if login == "" {
		return store.Fail(store.CodeInvalid, "the login is empty", nil)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE goauthgo_accounts SET login = $2 WHERE id = $1`, id, login)
	if err != nil && sqlState(err) == uniqueViolation {
		return store.Fail(store.CodeConflict, "the login is taken", nil)
	}
	return affected(res, err, "the account")
}

const sessionColumns = `token_hash, account_id, authenticated_at, last_seen_at, method, address`

func sessionArgs(n store.Session) []any {
	return []any{n.TokenHash[:], n.AccountID, n.AuthenticatedAt.UTC(), n.LastSeenAt.UTC(), n.Method, n.Address}
}

// insertError tłumaczy błąd wstawienia sesji: brak konta albo zajęty hasz.
func insertError(err error) error {
	switch sqlState(err) {
	case foreignKeyViolation:
		return notFound("the account of the session")
	case uniqueViolation:
		return store.Fail(store.CodeConflict, "the token hash is taken", nil)
	}
	return failure(err)
}

// CreateSession implements [store.Sessions].
func (s *Store) CreateSession(ctx context.Context, n store.Session) error {
	if n.AccountID == "" {
		return store.Fail(store.CodeInvalid, "the session needs an account ID", nil)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO goauthgo_sessions (`+sessionColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`, sessionArgs(n)...)
	if err != nil {
		return insertError(err)
	}
	if c, err := res.RowsAffected(); err != nil {
		return failure(err)
	} else if c == 0 {
		return store.Fail(store.CodeConflict, "the token hash is taken", nil)
	}
	return nil
}

type scanner interface{ Scan(dest ...any) error }

func scanSession(row scanner) (store.Session, error) {
	var n store.Session
	var h []byte
	if err := row.Scan(&h, &n.AccountID, &n.AuthenticatedAt, &n.LastSeenAt, &n.Method, &n.Address); err != nil {
		return store.Session{}, err
	}
	copy(n.TokenHash[:], h)
	return n, nil
}

// Session implements [store.Sessions].
func (s *Store) Session(ctx context.Context, h store.TokenHash) (store.Session, error) {
	n, err := scanSession(s.db.QueryRowContext(ctx,
		`SELECT `+sessionColumns+` FROM goauthgo_sessions WHERE token_hash = $1`, h[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return store.Session{}, notFound("the session")
	}
	if err != nil {
		return store.Session{}, failure(err)
	}
	return n, nil
}

// TouchSession implements [store.Sessions].
func (s *Store) TouchSession(ctx context.Context, h store.TokenHash, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE goauthgo_sessions SET last_seen_at = $2 WHERE token_hash = $1`, h[:], at.UTC())
	return affected(res, err, "the session")
}

// ReplaceSession implements [store.Sessions]. One statement removes the old row and inserts the new one, so two
// concurrent replacements cannot both succeed.
func (s *Store) ReplaceSession(ctx context.Context, old store.TokenHash, n store.Session) error {
	if n.AccountID == "" {
		return store.Fail(store.CodeInvalid, "the session needs an account ID", nil)
	}
	res, err := s.db.ExecContext(ctx, `WITH gone AS (DELETE FROM goauthgo_sessions WHERE token_hash = $7 RETURNING 1)
		INSERT INTO goauthgo_sessions (`+sessionColumns+`)
		SELECT $1::bytea, $2::text, $3::timestamptz, $4::timestamptz, $5::text, $6::text WHERE EXISTS (SELECT 1 FROM gone)`,
		append(sessionArgs(n), old[:])...)
	if err != nil {
		return insertError(err)
	}
	return affected(res, nil, "the session")
}

// DeleteSession implements [store.Sessions].
func (s *Store) DeleteSession(ctx context.Context, h store.TokenHash) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM goauthgo_sessions WHERE token_hash = $1`, h[:]); err != nil {
		return failure(err)
	}
	return nil
}

// DeleteAccountSessions implements [store.Sessions].
func (s *Store) DeleteAccountSessions(ctx context.Context, accountID string, keep ...store.TokenHash) (int, error) {
	var q strings.Builder
	q.WriteString(`DELETE FROM goauthgo_sessions WHERE account_id = $1`)
	args := []any{accountID}
	for i, h := range keep {
		q.WriteString(` AND token_hash <> $` + strconv.Itoa(i+2))
		args = append(args, h[:])
	}
	return count(s.db.ExecContext(ctx, q.String(), args...))
}

// DeleteAllSessions implements [store.Sessions].
func (s *Store) DeleteAllSessions(ctx context.Context) (int, error) {
	return count(s.db.ExecContext(ctx, `DELETE FROM goauthgo_sessions`))
}

// DeleteSessionsBefore implements [store.Sessions].
func (s *Store) DeleteSessionsBefore(ctx context.Context, idle, absolute time.Time) (int, error) {
	return count(s.db.ExecContext(ctx,
		`DELETE FROM goauthgo_sessions WHERE last_seen_at < $1 OR authenticated_at < $2`, idle.UTC(), absolute.UTC()))
}

// AccountSessions implements [store.Sessions].
func (s *Store) AccountSessions(ctx context.Context, accountID string) ([]store.Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionColumns+` FROM goauthgo_sessions
		WHERE account_id = $1 ORDER BY authenticated_at, token_hash`, accountID)
	if err != nil {
		return nil, failure(err)
	}
	defer rows.Close()
	var out []store.Session
	for rows.Next() {
		n, err := scanSession(rows)
		if err != nil {
			return nil, failure(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, failure(err)
	}
	return out, nil
}

// AttemptCount implements [store.Attempts].
func (s *Store) AttemptCount(ctx context.Context, k store.AttemptKey) (store.AttemptCount, error) {
	var c store.AttemptCount
	err := s.db.QueryRowContext(ctx, `SELECT failures, last_at, locked FROM goauthgo_attempts WHERE key = $1`, k[:]).
		Scan(&c.Failures, &c.LastAt, &c.Locked)
	if errors.Is(err, sql.ErrNoRows) {
		return store.AttemptCount{}, nil
	}
	if err != nil {
		return store.AttemptCount{}, failure(err)
	}
	return c, nil
}

// SetAttemptCount implements [store.Attempts]. The condition on the old state is part of the statement, so the
// database decides which of several concurrent callers succeeds.
func (s *Store) SetAttemptCount(ctx context.Context, k store.AttemptKey, old, next store.AttemptCount) error {
	if next.Failures <= 0 {
		return store.Fail(store.CodeInvalid, "the new count is not positive", nil)
	}
	var res sql.Result
	var err error
	if old.Failures == 0 {
		res, err = s.db.ExecContext(ctx, `INSERT INTO goauthgo_attempts (key, failures, last_at, locked)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, k[:], next.Failures, next.LastAt.UTC(), next.Locked)
	} else {
		res, err = s.db.ExecContext(ctx, `UPDATE goauthgo_attempts SET failures = $2, last_at = $3, locked = $4
			WHERE key = $1 AND failures = $5 AND last_at = $6 AND locked = $7`,
			k[:], next.Failures, next.LastAt.UTC(), next.Locked, old.Failures, old.LastAt.UTC(), old.Locked)
	}
	if err != nil {
		return failure(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return failure(err)
	}
	if n == 0 {
		return store.Fail(store.CodeConflict, "the counter has changed", nil)
	}
	return nil
}

// ResetAttempts implements [store.Attempts].
func (s *Store) ResetAttempts(ctx context.Context, k store.AttemptKey) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM goauthgo_attempts WHERE key = $1`, k[:]); err != nil {
		return failure(err)
	}
	return nil
}

// DeleteAttemptsBefore implements [store.Attempts].
func (s *Store) DeleteAttemptsBefore(ctx context.Context, t time.Time) (int, error) {
	return count(s.db.ExecContext(ctx, `DELETE FROM goauthgo_attempts WHERE last_at < $1 AND NOT locked`, t.UTC()))
}

// PutTOTP implements [store.Factors].
func (s *Store) PutTOTP(ctx context.Context, t store.TOTP) error {
	if t.AccountID == "" || len(t.Secret) == 0 {
		return store.Fail(store.CodeInvalid, "the generator needs an account ID and a secret", nil)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO goauthgo_totp
		(account_id, secret, algorithm, digits, period, confirmed, last_step, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (account_id) DO UPDATE SET secret = EXCLUDED.secret, algorithm = EXCLUDED.algorithm,
			digits = EXCLUDED.digits, period = EXCLUDED.period, confirmed = EXCLUDED.confirmed,
			last_step = EXCLUDED.last_step, created_at = EXCLUDED.created_at`,
		t.AccountID, t.Secret, t.Algorithm, t.Digits, t.Period, t.Confirmed, t.LastStep, t.CreatedAt.UTC())
	if err != nil {
		if sqlState(err) == foreignKeyViolation {
			return notFound("the account of the generator")
		}
		return failure(err)
	}
	return nil
}

// TOTP implements [store.Factors].
func (s *Store) TOTP(ctx context.Context, accountID string) (store.TOTP, error) {
	var t store.TOTP
	err := s.db.QueryRowContext(ctx, `SELECT account_id, secret, algorithm, digits, period, confirmed, last_step, created_at
		FROM goauthgo_totp WHERE account_id = $1`, accountID).
		Scan(&t.AccountID, &t.Secret, &t.Algorithm, &t.Digits, &t.Period, &t.Confirmed, &t.LastStep, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return store.TOTP{}, notFound("the generator")
	}
	if err != nil {
		return store.TOTP{}, failure(err)
	}
	return t, nil
}

// DeleteTOTP implements [store.Factors].
func (s *Store) DeleteTOTP(ctx context.Context, accountID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM goauthgo_totp WHERE account_id = $1`, accountID); err != nil {
		return failure(err)
	}
	return nil
}

// UseTOTPStep implements [store.Factors]. The comparison with the stored period is part of the statement, so
// the database decides which of several concurrent callers succeeds.
func (s *Store) UseTOTPStep(ctx context.Context, accountID string, step int64, confirm bool) error {
	res, err := s.db.ExecContext(ctx, `UPDATE goauthgo_totp SET last_step = $2, confirmed = confirmed OR $3
		WHERE account_id = $1 AND last_step < $2`, accountID, step, confirm)
	if err != nil {
		return failure(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return failure(err)
	}
	if n == 1 {
		return nil
	}
	if _, err := s.TOTP(ctx, accountID); err != nil {
		return err
	}
	return store.Fail(store.CodeConflict, "a code of this period was already accepted", nil)
}

// ReplaceBackupCodes implements [store.Factors].
func (s *Store) ReplaceBackupCodes(ctx context.Context, accountID string, codes []store.CodeHash) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM goauthgo_accounts WHERE id = $1)`, accountID).Scan(&exists); err != nil {
		return failure(err)
	}
	if !exists {
		return notFound("the account of the backup codes")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM goauthgo_backup_codes WHERE account_id = $1`, accountID); err != nil {
		return failure(err)
	}
	for _, c := range codes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO goauthgo_backup_codes (account_id, code_hash) VALUES ($1, $2)
			ON CONFLICT DO NOTHING`, accountID, c[:]); err != nil {
			return failure(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return failure(err)
	}
	return nil
}

// UseBackupCode implements [store.Factors].
func (s *Store) UseBackupCode(ctx context.Context, accountID string, code store.CodeHash) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM goauthgo_backup_codes WHERE account_id = $1 AND code_hash = $2`, accountID, code[:])
	return affected(res, err, "the backup code")
}

// CountBackupCodes implements [store.Factors].
func (s *Store) CountBackupCodes(ctx context.Context, accountID string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM goauthgo_backup_codes WHERE account_id = $1`, accountID).Scan(&n); err != nil {
		return 0, failure(err)
	}
	return n, nil
}

// PutResetToken implements [store.Resets].
func (s *Store) PutResetToken(ctx context.Context, t store.ResetToken) error {
	if t.AccountID == "" {
		return store.Fail(store.CodeInvalid, "the token needs an account ID", nil)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO goauthgo_reset_tokens (token_hash, account_id, expires_at)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, t.Hash[:], t.AccountID, t.ExpiresAt.UTC())
	if err != nil {
		if sqlState(err) == foreignKeyViolation {
			return notFound("the account of the token")
		}
		return failure(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return failure(err)
	} else if n == 0 {
		return store.Fail(store.CodeConflict, "the token hash is taken", nil)
	}
	return nil
}

func scanReset(row scanner) (store.ResetToken, error) {
	var t store.ResetToken
	var h []byte
	err := row.Scan(&h, &t.AccountID, &t.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ResetToken{}, notFound("the reset token")
	}
	if err != nil {
		return store.ResetToken{}, failure(err)
	}
	copy(t.Hash[:], h)
	return t, nil
}

// ResetToken implements [store.Resets].
func (s *Store) ResetToken(ctx context.Context, h store.TokenHash) (store.ResetToken, error) {
	return scanReset(s.db.QueryRowContext(ctx,
		`SELECT token_hash, account_id, expires_at FROM goauthgo_reset_tokens WHERE token_hash = $1`, h[:]))
}

// TakeResetToken implements [store.Resets]. One statement removes the row and returns it, so a token cannot be
// taken twice.
func (s *Store) TakeResetToken(ctx context.Context, h store.TokenHash) (store.ResetToken, error) {
	return scanReset(s.db.QueryRowContext(ctx,
		`DELETE FROM goauthgo_reset_tokens WHERE token_hash = $1 RETURNING token_hash, account_id, expires_at`, h[:]))
}

// DeleteAccountResetTokens implements [store.Resets].
func (s *Store) DeleteAccountResetTokens(ctx context.Context, accountID string) (int, error) {
	return count(s.db.ExecContext(ctx, `DELETE FROM goauthgo_reset_tokens WHERE account_id = $1`, accountID))
}

// DeleteResetTokensBefore implements [store.Resets].
func (s *Store) DeleteResetTokensBefore(ctx context.Context, t time.Time) (int, error) {
	return count(s.db.ExecContext(ctx, `DELETE FROM goauthgo_reset_tokens WHERE expires_at < $1`, t.UTC()))
}
