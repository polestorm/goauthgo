# Public API snapshots

One file per public package, `<package>.txt`, written by
`go test ./internal/project -run TestAPISnapshot -update` and compared by the same test without `-update`.
A change of a snapshot is reviewed by a person and recorded in an ADR or in `docs/CHANGELOG.md`.

Public packages as of stage 8 (2026-12-08): `csrf`, `event`, `flow`, `httpauth`, `memstore`, `password`, `session`,
`sqlstore`, `store`, `storetest`, `throttle`, `totp`. The list is `publicPackages` in
`internal/project/api_test.go`. The adapter module `adapters/gosigngo` has no snapshot yet.
