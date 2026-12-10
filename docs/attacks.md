# Attack catalogue

Criterion K3 of [ADR 0001](adr/0001-scope-and-acceptance.md): every attack below is a scenario of the test
`TestAttackCatalog` (`internal/attack/attack_test.go`, requirement `SAFE-009`). The test attacks over HTTP a small
application put together from the packages of the library the way `cmd/demo` does it, with the clock under its
control, and checks what stopped the attacker. Run it with `go test ./internal/attack -v`.

| Scenario | What the attacker does | What stops it | What the test measures |
|---|---|---|---|
| password guessing on one account | knows a login and tries a new password every second for 24 hours, each from another address | the delay on the login after 4 failures, from 30 seconds doubling to 1 hour | at most 40 of 86,400 guesses reach the hash; the owner signs in once the delay has passed |
| password guessing until the lock | waits out every delay | the lock at 100 failures in a row | exactly 100 guesses are checked; afterwards even the right password is refused without hashing |
| credential stuffing from one address | tries 3,600 leaked pairs of login and password, one per second, from one address | the delay on the client address | at most 30 pairs are checked in the hour; a user at another address signs in |
| account enumeration at sign-in | compares the answers for an existing, a missing, a locked and a closed account | one answer for all of them, and one hashing in each case | status, body, header fields and the number of hashings are equal |
| account enumeration at password reset | asks for a reset of an existing, a missing and a closed account | one answer for all of them | the answers are equal; one message is sent |
| session fixation | plants a session cookie in the browser of the victim before sign-in: an own valid session, or a made-up token | a new token at every sign-in; the planted session is ended | the cookie changes, and the planted token does not give the account of the victim |
| cross-site request forgery | makes the browser of the victim send a request that changes state: from another site, from a sibling subdomain, with a stolen token, with the token of another session, a sign-in from another site, a sign-in with GET | the origin check, the CSRF token of the session, and the refusal of safe methods | each forged request gets 403 (405 for GET) and changes nothing; the form of the application and a request of HTMX with the token pass |
| replay of a one-time code | knows the password, saw a code and uses it right after the victim | a code is accepted once, and never one older than the last accepted | the second use fails at once, 20 and 50 seconds later; an older code in the window fails; the password alone does not sign in |
| guessing a one-time code | knows the password and tries codes for an hour | the limit on failed codes of the account | at most 20 codes are checked in the hour |
| reuse of a reset token | uses a reset token again, an earlier token of the same account, a made-up token, a token past its time | tokens work once, a reset removes the other tokens of the account, tokens expire after 30 minutes | every such use fails; the reset ends the open sessions; the old password no longer works |
| stolen cookie after sign-out | copies the session cookie and uses it after the victim signed out, after 31 idle minutes, and after 12 hours of activity | the session is checked on the server at every request | the cookie gives no session in any of the three cases |
| resource exhaustion by hashing | sends 24 sign-ins at once to a server with 2 hashing slots | the limit on concurrent hashing | some are hashed, the rest get 503 at once; the owner signs in afterwards and is not delayed by the burst |
| oversized input | sends a password, a login and a cookie of 1 MB | size limits before hashing and before the store | nothing signs in; the password is not hashed |

Not in this test:

- **timing of the answers.** The catalogue compares the number of hashings, which is exact. The wall-clock
  comparison of an existing and a missing account is the test `TestUniformTiming` of the package `flow`; its
  numbers are in [testing.md](testing.md).
- **a scan with OWASP ZAP** of `cmd/demo`, the second half of K3: `tools/zap` runs it and the latest result is in
  [results/](results/) (`zap-<date>.txt`). On 2026-12-10 ZAP 2.17.1 raised no alert of high, medium or low risk
  after 2,941 requests of its active scan.
- **attacks on the calling application**: cross-site scripting in its pages, a missing reverse-proxy address,
  transport security. They are listed in [caller-responsibilities.md](caller-responsibilities.md).
