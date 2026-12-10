# Error and result codes

Status: 2026-12-10, stage 9: packages `password`, `store`, `session`, `csrf`, `httpauth`, `throttle`, `flow` and
`totp`.

Every error and every result of an operation carries a fixed code that the caller can translate. Messages are in
English and never contain a password, a code, a token or a secret. The test `TestErrorCatalog` keeps this table equal
to the code: every `Code…` constant has a row, every row has a constant, and every code is raised by a test.

| Code | Constant | Meaning |
|---|---|---|
| `password-mismatch` | `password.CodeMismatch` | The password does not match the hash. |
| `hash-malformed` | `password.CodeHashMalformed` | The stored string is not a canonical PHC string. |
| `hash-unsupported` | `password.CodeHashUnsupported` | The stored string is a PHC string of a function, a version or an option the library does not provide (anything but Argon2id version 19 without a key identifier and associated data). |
| `hash-parameters` | `password.CodeHashParameters` | A parameter, the salt or the digest of the stored string is outside the accepted bounds. |
| `params-invalid` | `password.CodeParamsInvalid` | The Argon2id parameters given to `Hash`, or the configuration given to `NewHasher`, are outside the accepted bounds. |
| `password-too-short` | `password.CodeTooShort` | The new password is shorter than the minimum length (15 characters, or 8 with a second factor, unless the policy raises them). |
| `password-too-long` | `password.CodeTooLong` | The password to be set is longer than 1024 bytes. |
| `password-context` | `password.CodeContext` | The new password is a word connected with the service or the account. |
| `password-common` | `password.CodeCommon` | The new password is on the list of common passwords. |
| `password-breached` | `password.CodeBreached` | The new password is in the set of breached passwords supplied by the application. |
| `hasher-busy` | `password.CodeBusy` | Too many passwords are being hashed at the same time; nothing was hashed. Answer with HTTP 503 and let the user try again. |
| `store-not-found` | `store.CodeNotFound` | The record, or a record it refers to, does not exist. |
| `store-conflict` | `store.CodeConflict` | A record with the same identifier, login or token hash already exists. |
| `store-invalid` | `store.CodeInvalid` | The record cannot be stored as given, for example its identifier is empty. |
| `store-failure` | `store.CodeFailure` | The store could not do the operation; the error wraps the cause, such as a database error. |
| `session-none` | `session.CodeNone` | The request carries no session: no cookie, a malformed one, or a token the store does not know. Ask the user to sign in. |
| `session-expired` | `session.CodeExpired` | The session passed its inactivity limit or its absolute limit and has been ended. Ask the user to sign in again. |
| `session-invalid` | `session.CodeInvalid` | The configuration or the arguments are not usable. |
| `session-store-failure` | `session.CodeStore` | The store failed; the error wraps its error. Treat the request as not signed in and answer with HTTP 503. |
| `session-limit` | `session.CodeLimit` | The account already has as many sessions as `Config.MaxPerAccount` allows and `Config.RefuseOverLimit` is set; no session was started. |
| `csrf-cross-origin` | `csrf.CodeCrossOrigin` | A request that changes state came from another origin. HTTP 403. |
| `csrf-token-missing` | `csrf.CodeTokenMissing` | A request that changes state within a session carries no CSRF token. HTTP 403. |
| `csrf-token-mismatch` | `csrf.CodeTokenMismatch` | The CSRF token of the request is not the token of its session. HTTP 403. |
| `csrf-form-invalid` | `csrf.CodeFormInvalid` | The form body in which the token was looked for is larger than the limit or malformed. HTTP 403. |
| `csrf-invalid` | `csrf.CodeInvalid` | The configuration of the CSRF protection is not usable. |
| `httpauth-sign-in-required` | `httpauth.CodeSignInRequired` | The page needs a signed-in user and the request has no valid session. HTTP 401, or a redirect to the sign-in page. |
| `httpauth-unavailable` | `httpauth.CodeUnavailable` | The session store failed, so the request could not be checked. HTTP 503. |
| `httpauth-invalid` | `httpauth.CodeInvalid` | The configuration of the middleware is not usable. |
| `throttle-wait` | `throttle.CodeWait` | The attempt comes too soon after a failure; the error says how long to wait. |
| `throttle-locked` | `throttle.CodeLocked` | The factor has reached the limit of failed attempts and stays locked until it is reset. |
| `throttle-invalid` | `throttle.CodeInvalid` | The configuration or the arguments of the limiter are not usable. |
| `throttle-store-failure` | `throttle.CodeStore` | The attempt store failed; the error wraps its error. The attempt must not proceed. |
| `login-failed` | `flow.CodeFailed` | The login or the password is not right, or the account may not sign in; the answer is the same in all these cases. HTTP 401. |
| `login-wait` | `flow.CodeWait` | Too many failed attempts; the error says how long to wait. Nothing was checked. HTTP 429 with `Retry-After`. |
| `login-locked` | `flow.CodeLocked` | The password of this login is locked after too many failed attempts, until it is reset. HTTP 429. |
| `login-busy` | `flow.CodeBusy` | Too many passwords are being hashed at the same time; nothing was checked. HTTP 503. |
| `login-unavailable` | `flow.CodeUnavailable` | A store failed; the error wraps the cause. Nobody was signed in. HTTP 503. |
| `login-session-limit` | `flow.CodeSessionLimit` | The credentials were right, but the account already has as many sessions as the application allows and the session manager refuses further sign-ins. Nobody was signed in. |
| `second-factor-enrollment-required` | `flow.CodeEnrollRequired` | The application requires a second factor and the session was started with the password alone; it can only set up a generator, re-authenticate and sign out. Show the enrolment page. |
| `flow-method` | `flow.CodeMethod` | An operation that changes state was called for a request with the method GET, HEAD or OPTIONS. |
| `flow-invalid` | `flow.CodeInvalid` | The configuration of the operations is not usable. |
| `login-second-factor-required` | `flow.CodeSecondFactor` | The password is right and the account has a second factor, but no code was given. Ask for the code and sign in again with both. |
| `login-code-failed` | `flow.CodeCodeFailed` | The password is right, but the one-time code or backup code is not, or was already used. HTTP 401. |
| `reauth-required` | `flow.CodeReauth` | The operation needs a session in which the user authenticated recently. |
| `reauth-session-ended` | `flow.CodeReauthEnded` | A re-authentication failed once too often and the session was ended; the user must sign in again. |
| `totp-already-enabled` | `flow.CodeTOTPEnabled` | The account already has a confirmed one-time password generator; disable it first. |
| `totp-not-enrolled` | `flow.CodeTOTPNotEnrolled` | The account has no generator waiting for confirmation, or none at all. |
| `totp-uri-invalid` | `totp.CodeURIInvalid` | The string is not an `otpauth://` address of a TOTP key that the library can use. |
| `login-password-change-required` | `flow.CodePasswordChange` | The login, the password and the code are right, but the password must be changed before the account can sign in. |
| `reset-invalid` | `flow.CodeResetInvalid` | The reset token is not valid: never issued, already used or expired, or its account may not sign in. |
| `login-taken` | `flow.CodeLoginTaken` | Another account, open or closed, has the login. |
| `account-not-found` | `flow.CodeAccountNotFound` | There is no account with the given identifier. |
| `account-not-allowed` | `flow.CodeNotAllowed` | The operation is not allowed in the present state of the account. |
