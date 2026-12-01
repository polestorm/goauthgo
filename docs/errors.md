# Error and result codes

Status: 2026-12-01, stage 1: package `password`.

Every error and every result of an operation carries a fixed code that the caller can translate. Messages are in
English and never contain a password, a code, a token or a secret. The test `TestErrorCatalog` keeps this table equal
to the code: every `Code…` constant has a row, every row has a constant, and every code is raised by a test.

| Code | Constant | Meaning |
|---|---|---|
| `password-mismatch` | `password.CodeMismatch` | The password does not match the hash. |
| `hash-malformed` | `password.CodeHashMalformed` | The stored string is not a canonical PHC string. |
| `hash-unsupported` | `password.CodeHashUnsupported` | The stored string is a PHC string of a function, a version or an option the library does not provide (anything but Argon2id version 19 without a key identifier and associated data). |
| `hash-parameters` | `password.CodeHashParameters` | A parameter, the salt or the digest of the stored string is outside the accepted bounds. |
| `params-invalid` | `password.CodeParamsInvalid` | The Argon2id parameters given to `Hash` are outside the accepted bounds. |
