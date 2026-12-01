# goauthgo

Authentication for server-rendered Go web applications with local accounts: password hashing (Argon2id), sessions,
CSRF protection, throttling and lockout, TOTP, password reset and re-authentication before an electronic signature.
Written from NIST SP 800-63B, the OWASP ASVS and the RFCs. No cgo, no dependencies outside the Go standard library.

**Status: stage 2 of 9 done (2026-12-01). The package `password` hashes and verifies passwords with Argon2id,
checks new passwords against a policy and a list of common passwords, and limits concurrent hashing; sessions, CSRF
protection, throttling, TOTP and the rest are not written yet.** Do not use it in production: the parameters are
not calibrated yet and nothing but the package `password` exists.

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

Argon2id and BLAKE2b are written in this module from RFC 9106 and RFC 7693. They pass every test vector of both
documents, and Argon2id gives the same output as `golang.org/x/crypto/argon2` v0.59.0 on 100,000 random inputs
([raw result](docs/results/compare-2026-12-01.txt), [how it was measured](docs/testing.md)). In that run our
implementation was 7 to 21 % slower than `x/crypto` on darwin/arm64; there is no measurement on amd64 yet.

- what we build and how we will know it is done: [docs/adr/0001-scope-and-acceptance.md](docs/adr/0001-scope-and-acceptance.md)
- the stages: [docs/roadmap.md](docs/roadmap.md)
- how it is put together: [docs/design.md](docs/design.md)
- what we may read and what we may not: [docs/provenance.md](docs/provenance.md)
- error codes: [docs/errors.md](docs/errors.md)
- decisions still open: [docs/adr/open-questions.md](docs/adr/open-questions.md)
- which point of ASVS 5.0.0, NIST SP 800-63B-4, Part 11 §11.300 and Annex 11 maps to what (a draft until the code
  exists): [requirements/standards.md](requirements/standards.md)
- what the calling application must do itself: [docs/caller-responsibilities.md](docs/caller-responsibilities.md)

Known limit of version 1: passwords with TOTP are not phishing-resistant, so NIST AAL2 is not met in full without an
authenticator the application adds itself (ADR 0003).

Not in scope: authorization (who may do what), single sign-on (OIDC, SAML, LDAP), user interface templates.
