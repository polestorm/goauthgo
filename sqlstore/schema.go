package sqlstore

// migrations to kolejne wersje układu tabel. Wpisu raz wydanego nie zmieniamy: zmiana układu to nowy wpis na końcu
// (ADR 0005 pkt 4). Tabela goauthgo_schema zapisuje, które wersje baza już ma.
var migrations = []string{
	// 1: konta i sesje (etap 3)
	`CREATE TABLE goauthgo_accounts (
	id                   text PRIMARY KEY CHECK (id <> ''),
	login                text NOT NULL UNIQUE CHECK (login <> ''),
	password_hash        text NOT NULL,
	state                text NOT NULL CHECK (state IN ('active', 'locked', 'disabled')),
	must_change_password boolean NOT NULL,
	created_at           timestamptz NOT NULL,
	password_changed_at  timestamptz
);
CREATE TABLE goauthgo_sessions (
	token_hash       bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
	account_id       text NOT NULL REFERENCES goauthgo_accounts (id),
	authenticated_at timestamptz NOT NULL,
	last_seen_at     timestamptz NOT NULL,
	method           text NOT NULL,
	address          text NOT NULL
);
CREATE INDEX goauthgo_sessions_account ON goauthgo_sessions (account_id);
CREATE INDEX goauthgo_sessions_last_seen ON goauthgo_sessions (last_seen_at);`,
	// 2: liczniki nieudanych prób (etap 5)
	`CREATE TABLE goauthgo_attempts (
	key      bytea PRIMARY KEY CHECK (octet_length(key) = 32),
	failures integer NOT NULL CHECK (failures > 0),
	last_at  timestamptz NOT NULL,
	locked   boolean NOT NULL
);
CREATE INDEX goauthgo_attempts_last_at ON goauthgo_attempts (last_at);`,
	// 3: drugi składnik (etap 6)
	`CREATE TABLE goauthgo_totp (
	account_id text PRIMARY KEY REFERENCES goauthgo_accounts (id),
	secret     bytea NOT NULL CHECK (octet_length(secret) > 0),
	algorithm  text NOT NULL,
	digits     integer NOT NULL,
	period     integer NOT NULL,
	confirmed  boolean NOT NULL,
	last_step  bigint NOT NULL,
	created_at timestamptz NOT NULL
);
CREATE TABLE goauthgo_backup_codes (
	account_id text NOT NULL REFERENCES goauthgo_accounts (id),
	code_hash  bytea NOT NULL CHECK (octet_length(code_hash) = 32),
	PRIMARY KEY (account_id, code_hash)
);`,
	// 4: tokeny resetu hasła (etap 7)
	`CREATE TABLE goauthgo_reset_tokens (
	token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
	account_id text NOT NULL REFERENCES goauthgo_accounts (id),
	expires_at timestamptz NOT NULL
);
CREATE INDEX goauthgo_reset_tokens_account ON goauthgo_reset_tokens (account_id);`,
}

// Schema returns the SQL statements that create the tables, one string for each version of the schema, in
// order. [Store.Migrate] runs them; an application that manages its database schema with its own tool runs them
// there instead and records the versions in the table goauthgo_schema as Migrate does.
func Schema() []string {
	return append([]string(nil), migrations...)
}

const schemaTable = `CREATE TABLE IF NOT EXISTS goauthgo_schema (
	version    integer PRIMARY KEY,
	applied_at timestamptz NOT NULL DEFAULT now()
)`
