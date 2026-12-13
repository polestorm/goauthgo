# goauthgo

Authentication for server-rendered Go web applications with local accounts: password hashing (Argon2id), sessions,
CSRF protection, throttling and lockout, TOTP, password reset and re-authentication before an electronic signature.
Written from NIST SP 800-63B, the OWASP ASVS and the RFCs. No cgo, no dependencies outside the Go standard library.

There is no comparison table: goauthgo has not been measured against other authentication libraries. The one
comparison it makes, its own Argon2id against `golang.org/x/crypto/argon2`, is described under
[How the comparison was measured](#how-the-comparison-was-measured).

## Why goauthgo

- **One library for the whole sign-in path**: passwords, sessions, CSRF, limits on failed attempts, a second
  factor, password reset and re-authentication, tied together by the package `flow`.
- **Written to the standards, and checked against them**: every point of OWASP ASVS 5.0.0 (level 2,
  authentication, sessions and CSRF), NIST SP 800-63B-4 and 21 CFR Part 11 §11.300 is either met with a test or
  assigned to the calling application ([requirements/standards.md](requirements/standards.md), in Polish;
  [docs/caller-responsibilities.md](docs/caller-responsibilities.md)).
- **No dependencies**: Argon2id and BLAKE2b are written in this module from RFC 9106 and RFC 7693 and pass every
  test vector of both; the application brings only its database driver.
- **Attacks are tests**: thirteen attacks run over HTTP against the whole stack
  ([docs/attacks.md](docs/attacks.md)).
- **Every outcome is a security event** the application records for its audit trail
  ([docs/events.md](docs/events.md)), and every error has a fixed code ([docs/errors.md](docs/errors.md)).
- **Secrets stay put**: the library never sends a password anywhere, and the database holds only hashes of
  session and reset tokens.

Where goauthgo is weak:

- Passwords with TOTP are not phishing-resistant, so NIST AAL2 is not met in full without an authenticator the
  application adds itself (ADR 0003).
- Password hashes are salted Argon2id without an additional keyed step (a "pepper"), which NIST SP 800-63B-4
  recommends but does not require ([ADR 0010](docs/adr/0010-no-pepper.md), in Polish): whoever obtains a copy of
  the database can guess passwords offline at the speed Argon2id allows.
- Its Argon2id was 7 to 21 % slower than `x/crypto` in our measurement.
- The first consuming application has not accepted it yet; version 1.0.0 follows that acceptance.
- Only PostgreSQL has a store; other databases need their own implementation of the interfaces in `store`.
- Not in scope: authorization (who may do what), single sign-on (OIDC, SAML, LDAP), user interface templates.

Each operation below also lists its own known limits.

## Contents

- `password`: Argon2id hashing and verification, the password policy, the list of common passwords
- `session`: session cookies; `store`: the interfaces of the data store; `sqlstore`: PostgreSQL; `memstore`: in
  memory, for tests; `storetest`: the tests every store must pass
- `csrf` and `httpauth`: CSRF protection and the middleware, also for HTMX
- `throttle`: limits on failed attempts; `totp`: one-time codes and backup codes
- `flow`: sign-in, accounts, password change and reset, re-authentication; `event`: security events
- `adapters/gosigngo`: a module of its own that turns `flow` into the `Reauthenticator` of gosigngo
- `cmd/demo`: a small application that shows all of it
- `tools/`: `fetch`, `fuzz`, `compare`, `pwlist`, `pgtest`, `bench`, `evidence`, `zap`, `e2e`; each is a module
  of its own
- `requirements/`: the requirements and the map of standards, each with a test; `docs/`: decisions, plan,
  measurements

## Usage

### Passwords

```go
hasher, err := password.NewHasher(password.Config{}) // one per application; limits concurrent hashing

// setting a password: length, common passwords, words of the service and of the account
var policy password.Policy
err = policy.Check(candidate, password.Subject{Words: []string{email}}) // nil, or *password.Error with a fixed Code
stored, err := hasher.Hash(ctx, candidate)

// login
err = hasher.Verify(ctx, given, stored)
if err == nil && hasher.NeedsRehash(stored) {
	stored, err = hasher.Hash(ctx, given) // move the account to the current parameters
}
```

The policy follows NIST SP 800-63B-4: at least 15 characters (8 when the account has a second factor), no rules
about the kinds of characters, and the whole password compared with a block list. The embedded list holds the
10,000 most frequent passwords of at least 8 characters from a public collection
([source and licence](NOTICE)); the application can replace or extend it and can add its own set of breached
passwords. The library never sends a password anywhere.

### Sessions

Sessions follow NIST SP 800-63B-4 section 5 and the OWASP ASVS chapter 7:

```go
db, _ := sql.Open("pgx", dsn)   // the application brings the driver; the module itself has no dependencies
st := sqlstore.New(db)
err = st.Migrate(ctx)           // tables goauthgo_*
sessions, err := session.New(session.Config{Store: st})

s, err := sessions.Start(ctx, w, r, session.Start{AccountID: id, Method: "password"}) // after authentication
s, err = sessions.Load(ctx, r)   // at every request: nil, or *session.Error with session-none or session-expired
err = sessions.End(ctx, w, r)    // sign-out
```

The token is 256 random bits; the database holds only its SHA-256 hash. The cookie is `__Host-session` with
`Secure`, `HttpOnly` and `SameSite=Lax`. A session ends after 30 minutes without activity or 12 hours after
sign-in (both configurable), checked on the server at every request. `sqlstore` is tested with PostgreSQL 16, 17
and 18; other databases need their own implementation of the interfaces in `store`, which the tests in
`storetest` check.

### Middleware and CSRF

The middleware wraps the whole application:

```go
auth, err := httpauth.New(httpauth.Config{Sessions: sessions})
mux.Handle("GET /documents", auth.Require(documents)) // signed-in users only; httpauth.Session(r) in the handler
http.ListenAndServe(addr, auth.Handler(mux))
```

A request that changes state is refused with 403 when it comes from another origin (`net/http.CrossOriginProtection`)
or, within a session, lacks the CSRF token of that session in a form field or in the `X-CSRF-Token` header. A
request made by HTMX without a valid session gets `HX-Redirect` to the sign-in page. Known limits: the sign-in
form itself has no token and relies on the origin check, and multipart forms must send the token in the header.
`cmd/demo` shows all of it in a small application.

### Signing in

Signing in is one call that applies the limits on failed attempts, verifies the password and starts the session:

```go
s, err := f.Login(ctx, w, r, flow.Credentials{Login: login, Password: pw, Code: code})
// *flow.Error with login-failed, login-second-factor-required, login-code-failed, login-wait, login-locked, ...
```

After three free attempts every further failure on a login makes the next try wait, from 30 seconds doubling up
to an hour; at 100 failures (the bound of NIST SP 800-63B-4) the password is locked until it is reset. Failures
are also counted per client address, which only delays. A wrong password, an unknown login and a locked account
get the same answer in comparable time: in a test the median answer took 34.3 ms for an existing account and
35.0 ms for a missing one ([how it was measured](docs/testing.md)). Known limits: anyone who knows a login can
delay its owner, and with the default policy lock the password after almost four days of continuous attempts;
an account whose hash still has older parameters answers in a different time until its owner signs in.

### Second factor

The second factor is TOTP (RFC 6238), the codes of authenticator applications, with ten single-use backup codes:

```go
e, err := f.EnrollTOTP(ctx, s)                    // e.URI is the otpauth:// address to show as a QR code
codes, err := f.ConfirmTOTP(ctx, w, r, s, typed)  // in force after one right code; returns the backup codes
```

HOTP and TOTP pass every test value of RFC 4226 and RFC 6238. A code is accepted once, in a window of one period
each way. Known limits: TOTP is not phishing-resistant; with the default window a code is accepted for up to 90
seconds, longer than the 30 seconds of ASVS V6.5.5 ([ADR 0007](docs/adr/0007-totp-window.md)); the
application draws the QR code itself; backup codes are 24 characters long.

### Accounts, password change and reset

Accounts, passwords and recovery are operations of the same `flow.Flow`:

```go
acc, err := f.CreateAccount(ctx, admin, login)           // no password yet
msg, err := f.IssueReset(ctx, admin, acc.ID)             // a one-time token the owner sets the password with
err = f.RequestReset(ctx, r, login)                      // "forgot password": same answer for every login
err = f.ResetPassword(ctx, r, token, newPassword, code)  // needs the second factor if the account has one
err = f.ChangePassword(ctx, s, current, newPassword)
```

Accounts are never deleted, only closed, and a closed account keeps its login until an administrator gives it
to another account. An administrator starts a reset but never chooses or learns a password. Every operation
reports a security event ([list](docs/events.md)) to the application before it returns, and fails if the
application cannot record it. Known limit: the library does not send e-mail, so the time of the answer to a
reset request depends on how fast the application hands the message over.

### Re-authentication before a signature

Before a sensitive change or an electronic signature the user proves their identity again in the same session:

```go
s, err = f.Reauthenticate(ctx, w, r, flow.Credentials{Password: pw, Code: code}) // new token, limits start anew
c, err := f.ConfirmIdentity(ctx, s, flow.Credentials{Password: pw, Code: code}, flow.AllComponents) // one act
```

`Reauthenticate` renews the session, after which the operations that need a recent authentication work for ten
minutes. `ConfirmIdentity` checks the credentials for one act and leaves the session as it is; the module
[`adapters/gosigngo`](adapters/gosigngo) turns it into the `Reauthenticator` of the signing library gosigngo.
Failed attempts are counted on the session, apart from sign-in, and the fifth in a row ends the session. The
adapter requires gosigngo v0.1.0, whose `ceremony` API may still change before its 1.0.0. Known limit: a one-time
code used to sign in cannot be used again to sign within the same 30 seconds.

### Sessions of an account

A user sees the sessions of the account and ends any of them; the application may limit their number and may
require the second factor:

```go
list, err := f.Sessions(ctx, s)             // sign-in time, last activity, address; list[i].ID == s.ID is this one
ended, err := f.EndSession(ctx, s, id)      // needs a recent authentication
sessions, err := session.New(session.Config{Store: st, MaxPerAccount: 3}) // the oldest one ends at the fourth sign-in
f, err := flow.New(ctx, flow.Config{RequireSecondFactor: true /* ... */})
if f.EnrollmentRequired(s) { /* show only the page that sets up the authenticator application */ }
```

With `RequireSecondFactor` an account without a generator still signs in with its password, but its session can
only set one up. Known limits: the application itself must keep such a session away from its other pages; two
sign-ins of one account at the same moment may leave it one session over the limit.

## Status

Version 0.1.0 (2026-12-11), with a signed tag: all nine stages of the [plan](docs/roadmap.md) (in Polish) are
done on the side of the library. It is a first release for the consuming application to try: the first consumer
has not accepted it yet, and 1.0.0 follows that acceptance. The API may change before 1.0.

Fuzzing of the released code: each of the four parsers has passed 24 core-hours on the code of its package as
released, the longest run 8 hours of wall-clock time, without a finding. Every campaign and every run of the test
corpora is in [docs/test-log.md](docs/test-log.md), the changes in [docs/CHANGELOG.md](docs/CHANGELOG.md) (in
Polish).

Please report a vulnerability privately, not in a public issue:
[Report a vulnerability](https://github.com/polestorm/goauthgo/security/advisories/new) on the Security tab of the
repository.

## The test corpus

- **Test vectors** are cut by the tests from the texts of RFC 9106, RFC 7693, RFC 4226 and RFC 6238, so no
  vector is copied by hand or taken from another implementation. The texts, the ASVS requirement list and the
  password collection are fetched, not committed: `testdata/sources.json` lists each with its address and
  SHA-256 checksum, and `go -C tools/fetch run . -root ../..` downloads and checks them
  ([testdata/README.md](testdata/README.md), in Polish).
- **Stored hashes**: 48 hashes in the format of the library goauthgo replaces verify unchanged
  (`password/testdata/gopasshashgo.txt`).
- **Attack catalogue**: the [attack catalogue](docs/attacks.md) lists thirteen attacks that a test runs over
  HTTP against the whole stack: in it, of 86,400 password guesses on one account in 24 hours at most 40 reach the
  hash, and of 3,600 leaked pairs tried from one address in an hour at most 30. How failed attempts are limited,
  with every default, is in [docs/throttling.md](docs/throttling.md).
- **Scan**: OWASP ZAP 2.17.1 raised no alert of high, medium or low risk against `cmd/demo` on 2026-12-10
  ([result](docs/results/zap-2026-12-10.txt)); the forms that check a password inside a session were left out of
  its active scan ([why](docs/adr/0009-scan-and-browser-tools.md), in Polish).

## How the comparison was measured

No comparison with other authentication libraries has been measured, so this README has no comparison table.
What has been measured:

Argon2id and BLAKE2b are written in this module from RFC 9106 and RFC 7693. They pass every test vector of both
documents, and Argon2id gives the same output as `golang.org/x/crypto/argon2` v0.59.0 on 100,000 random inputs
([raw result](docs/results/compare-2026-12-01.txt), [how it was measured](docs/testing.md)). In that run our
implementation was 7 to 21 % slower than `x/crypto` on darwin/arm64. With the default parameters (64 MiB, 3
passes, 4 lanes) one hash took a median of 29.8 ms on an Apple M4 and 160.7 ms on a four-core Celeron J4125
(linux/amd64), and a request with a valid session cost 0.9 µs and 9.5 µs of library time
([raw result](docs/results/bench-2026-12-10.txt), one run on each machine, 2026-12-10). Measure on your own
server with `go -C tools/bench run .`.

## Documentation

- what we build and how we will know it is done: [docs/adr/0001-scope-and-acceptance.md](docs/adr/0001-scope-and-acceptance.md)
- the stages: [docs/roadmap.md](docs/roadmap.md)
- how it is put together: [docs/design.md](docs/design.md)
- what we may read and what we may not: [docs/provenance.md](docs/provenance.md)
- error codes: [docs/errors.md](docs/errors.md); security events: [docs/events.md](docs/events.md)
- limits on failed attempts: [docs/throttling.md](docs/throttling.md); attacks the tests run: [docs/attacks.md](docs/attacks.md)
- decisions still open: [docs/adr/open-questions.md](docs/adr/open-questions.md)
- fuzzing campaigns and runs of the test corpora per release: [docs/test-log.md](docs/test-log.md); the fuzzing
  journal with every run: [docs/fuzzing.md](docs/fuzzing.md) (in Polish); dated measurements:
  [docs/testing.md](docs/testing.md) (in Polish)
- which point of ASVS 5.0.0, NIST SP 800-63B-4, Part 11 §11.300 and Annex 11 maps to what:
  [requirements/standards.md](requirements/standards.md) (in Polish); `go -C tools/evidence run . -root ../..`
  writes the evidence pack, every requirement and point with its tests and their result
- what the calling application must do itself: [docs/caller-responsibilities.md](docs/caller-responsibilities.md)

## License

Apache 2.0 (see [LICENSE](LICENSE)); copyright, the source of the embedded password list and the test data of
other authors are in [NOTICE](NOTICE).
