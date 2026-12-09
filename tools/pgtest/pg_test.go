// Pakiet pgtest sprawdza sqlstore na prawdziwym PostgreSQL (ADR 0005 pkt 3). Jest osobnym modułem, bo potrzebuje
// sterownika i serwera bazy, a biblioteka nie ma zależności.
//
// Skąd baza:
//   - GOAUTHGO_PG_DSN ustawione: testy łączą się z tą bazą (tak biegnie CI, z kontenerem PostgreSQL 16, 17 i 18);
//     tabele goauthgo_* są w niej usuwane i tworzone na nowo;
//   - w przeciwnym razie test pobiera i uruchamia PostgreSQL w katalogu out/pgtest repozytorium
//     (github.com/fergusstrange/embedded-postgres; wersja z GOAUTHGO_PG_VERSION: 16, 17 albo 18, domyślnie 18).
package pgtest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/lib/pq"

	"github.com/polestorm/goauthgo/sqlstore"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/storetest"
)

var dsn string

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	dsn = os.Getenv("GOAUTHGO_PG_DSN")
	if dsn == "" {
		versions := map[string]embeddedpostgres.PostgresVersion{
			"16": embeddedpostgres.V16, "17": embeddedpostgres.V17, "18": embeddedpostgres.V18, "": embeddedpostgres.V18,
		}
		version, ok := versions[os.Getenv("GOAUTHGO_PG_VERSION")]
		if !ok {
			fmt.Fprintln(os.Stderr, "GOAUTHGO_PG_VERSION must be 16, 17 or 18")
			return 2
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		dir, err := filepath.Abs(filepath.Join("..", "..", "out", "pgtest"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		work := filepath.Join(dir, string(version))
		pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().
			Version(version).Port(uint32(port)).Database("goauthgo").Username("goauthgo").Password("goauthgo").
			CachePath(filepath.Join(dir, "cache")).RuntimePath(filepath.Join(work, "run")).
			DataPath(filepath.Join(work, "data")).BinariesPath(filepath.Join(work, "bin")).
			StartTimeout(2 * time.Minute).Logger(nil))
		if err := pg.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "start of the embedded PostgreSQL:", err)
			return 2
		}
		defer pg.Stop()
		dsn = fmt.Sprintf("postgres://goauthgo:goauthgo@127.0.0.1:%d/goauthgo?sslmode=disable", port)
	}
	return m.Run()
}

func open(t *testing.T, driver string) *sql.DB {
	t.Helper()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// fresh zwraca magazyn z pustymi, świeżo utworzonymi tabelami.
func fresh(t *testing.T, driver string) (*sqlstore.Store, *sql.DB) {
	t.Helper()
	db := open(t, driver)
	if _, err := db.Exec(`DROP TABLE IF EXISTS goauthgo_reset_tokens, goauthgo_backup_codes, goauthgo_totp, goauthgo_attempts, goauthgo_sessions, goauthgo_accounts, goauthgo_schema`); err != nil {
		t.Fatal(err)
	}
	s := sqlstore.New(db)
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s, db
}

// sqlstore przechodzi wspólne testy zgodności na PostgreSQL z oboma popularnymi sterownikami.
// REQ: STO-001
func TestConformance(t *testing.T) {
	var version string
	if err := open(t, "pgx").QueryRow(`SHOW server_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s", version)
	for _, driver := range []string{"pgx", "postgres"} {
		t.Run(driver, func(t *testing.T) {
			storetest.Run(t, func(t *testing.T) store.Store {
				s, _ := fresh(t, driver)
				return s
			})
		})
	}
}

// Migrate tworzy tabele w pustej bazie, powtórzone niczego nie zmienia, wywołane równocześnie z wielu instancji
// kończy się jednym układem tabel, a nowszego układu niż znany biblioteka nie rusza. Nie powstaje żadne konto.
// REQ: STO-002 ACC-007
func TestMigrate(t *testing.T) {
	ctx := context.Background()
	s, db := fresh(t, "pgx")
	count := func(table string) (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	versions := len(sqlstore.Schema())
	if got := count("goauthgo_schema"); got != versions {
		t.Fatalf("%d schema versions recorded, want %d", got, versions)
	}
	if count("goauthgo_accounts") != 0 || count("goauthgo_sessions") != 0 || count("goauthgo_attempts") != 0 {
		t.Error("a new database holds accounts or sessions")
	}
	if err := s.CreateAccount(ctx, store.Account{ID: "a1", Login: "user@example.org", State: store.StateActive, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if count("goauthgo_schema") != versions || count("goauthgo_accounts") != 1 {
		t.Error("the second Migrate changed the database")
	}

	// osiem instancji startuje naraz na pustej bazie
	if _, err := db.Exec(`DROP TABLE goauthgo_reset_tokens, goauthgo_backup_codes, goauthgo_totp, goauthgo_attempts, goauthgo_sessions, goauthgo_accounts, goauthgo_schema`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- sqlstore.New(open(t, "pgx")).Migrate(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Migrate: %v", err)
		}
	}
	if got := count("goauthgo_schema"); got != versions {
		t.Errorf("after concurrent Migrate: %d schema versions, want %d", got, versions)
	}

	// baza z układem w wersji 1 (wydanie z etapu 3) i danymi: Migrate dokłada brakujące wersje, dane zostają
	if _, err := db.Exec(`DROP TABLE goauthgo_reset_tokens, goauthgo_backup_codes, goauthgo_totp, goauthgo_attempts, goauthgo_sessions, goauthgo_accounts, goauthgo_schema`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(sqlstore.Schema()[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE goauthgo_schema (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
		INSERT INTO goauthgo_schema (version) VALUES (1);
		INSERT INTO goauthgo_accounts VALUES ('old-1', 'old@example.org', '', 'active', false, now(), NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate from version 1: %v", err)
	}
	if count("goauthgo_schema") != versions || count("goauthgo_accounts") != 1 || count("goauthgo_attempts") != 0 {
		t.Error("Migrate from version 1 did not bring the schema up to date or lost data")
	}
	if a, err := s.AccountByLogin(ctx, "old@example.org"); err != nil || a.ID != "old-1" {
		t.Errorf("the account from before the migration: %+v, %v", a, err)
	}

	// baza z nowszym układem: odmowa ze stałym kodem, bez zmian
	if _, err := db.Exec(`INSERT INTO goauthgo_schema (version) VALUES ($1)`, versions+1); err != nil {
		t.Fatal(err)
	}
	var e *store.Error
	if err := s.Migrate(ctx); !errors.As(err, &e) || e.Code != store.CodeFailure {
		t.Errorf("Migrate on a newer schema: %v", err)
	}
}

// Błąd bazy wraca jako store-failure z przyczyną w Err, a nie jako goły błąd sterownika.
// REQ: STO-004
func TestFailure(t *testing.T) {
	s, db := fresh(t, "pgx")
	db.Close()
	_, err := s.Account(context.Background(), "a1")
	var e *store.Error
	if !errors.As(err, &e) || e.Code != store.CodeFailure || e.Err == nil {
		t.Errorf("after the database was closed: %v", err)
	}
}

// W tabelach nie ma kolumny na sekret w postaci jawnej: sesja jest zapisana pod skrótem tokenu o stałej długości.
// REQ: STO-003
func TestSchemaColumns(t *testing.T) {
	_, db := fresh(t, "pgx")
	rows, err := db.Query(`SELECT table_name || '.' || column_name || ' ' || data_type FROM information_schema.columns
		WHERE table_name LIKE 'goauthgo\_%' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		got = append(got, c)
	}
	want := []string{
		"goauthgo_accounts.created_at timestamp with time zone", "goauthgo_accounts.id text",
		"goauthgo_accounts.login text", "goauthgo_accounts.must_change_password boolean",
		"goauthgo_accounts.password_changed_at timestamp with time zone", "goauthgo_accounts.password_hash text",
		"goauthgo_accounts.state text", "goauthgo_attempts.failures integer", "goauthgo_attempts.key bytea",
		"goauthgo_attempts.last_at timestamp with time zone", "goauthgo_attempts.locked boolean",
		"goauthgo_backup_codes.account_id text", "goauthgo_backup_codes.code_hash bytea",
		"goauthgo_reset_tokens.account_id text", "goauthgo_reset_tokens.expires_at timestamp with time zone",
		"goauthgo_reset_tokens.token_hash bytea", "goauthgo_schema.applied_at timestamp with time zone",
		"goauthgo_schema.version integer", "goauthgo_sessions.account_id text", "goauthgo_sessions.address text",
		"goauthgo_sessions.authenticated_at timestamp with time zone",
		"goauthgo_sessions.last_seen_at timestamp with time zone", "goauthgo_sessions.method text",
		"goauthgo_sessions.token_hash bytea", "goauthgo_totp.account_id text", "goauthgo_totp.algorithm text",
		"goauthgo_totp.confirmed boolean", "goauthgo_totp.created_at timestamp with time zone", "goauthgo_totp.digits integer",
		"goauthgo_totp.last_step bigint", "goauthgo_totp.period integer", "goauthgo_totp.secret bytea",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("columns:\n got %v\nwant %v", got, want)
	}
}
