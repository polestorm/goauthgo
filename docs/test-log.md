# Test log

For every release: its date and commit, every fuzzing campaign on its code and every run of the test corpora.
Entries are appended, never corrected; a later finding about an earlier entry is a new entry that points back.
The per-run fuzzing journal, in Polish, with the short local runs and the description of the one finding, is
[docs/fuzzing.md](fuzzing.md); the dated measurements, in Polish, are in [docs/testing.md](testing.md).

Fuzzing time is counted in core-hours per fuzzer: wall-clock time times the number of processes, on a station
where every process has a core of its own. Only binaries built with coverage instrumentation
(`go test -c -fuzz=Fuzz`) count. A change in the code of a package resets the count of its fuzzer.

## v0.1.0 (2026-12-11, commit `54a5a53`)

### Fuzzing

The campaigns that count for the release: each fuzzer on the code of its package as released. Stations: Mac
mini M5 Pro (Apple M5 Pro, darwin/arm64), Go 1.26.6.

| Fuzzer | Commit | Station | From – to | Wall-clock | Processes | Core-hours | Executions | Findings |
|---|---|---|---|---|---:|---:|---:|---|
| `FuzzParsePHC` (`password`) | `e42c6af` | M5 Pro | 2026-12-09 20:05 – 2026-12-10 04:05 | 8 h | 3 | 24 | 4,054,429,882 | none |
| `FuzzParseForm` (`csrf`) | `e42c6af` | M5 Pro | 2026-12-09 20:05 – 2026-12-10 04:05 | 8 h | 3 | 24 | 2,485,946,094 | none |
| `FuzzParseOTPAuth` (`totp`) | `878de5a` | M5 Pro | 2026-12-10 11:33 – 15:33 | 4 h | 6 | 24 | 4,129,677,593 | none |
| `FuzzParseCookie` (`session`) | `a7c7b64` | M5 Pro | 2026-12-11 07:35 – 09:35 | 2 h | 12 | 24 | 2,606,921,338 | none |

Earlier campaigns, on code that changed afterwards or superseded by the rows above:

| Fuzzer | Commit | Station | Started | Wall-clock | Processes | Core-hours | Executions | Findings |
|---|---|---|---|---|---:|---:|---:|---|
| `FuzzParsePHC` (`password`) | `aa44f34` | M6 (Apple M6, darwin/arm64) | 2026-12-02 04:11 | 25 h | 6 | 150 | 29,049,173,037 | none |
| `FuzzParsePHC` (`password`) | `b599f27` | M5 Pro | 2026-12-05 03:41 | 4 h | 6 | 24 | 4,484,833,394 | none |
| `FuzzParseCookie` (`session`) | `b599f27` | M5 Pro | 2026-12-05 03:41 | 4 h | 6 | 24 | 2,421,084,245 | none |
| `FuzzParsePHC` (`password`) | `0e2f8ad` | M6 | 2026-12-07 17:36 | 12 h | 2 | 24 | 4,553,913,252 | none |
| `FuzzParseForm` (`csrf`) | `0e2f8ad` | M6 | 2026-12-07 17:36 | 12 h | 2 | 24 | 3,029,517,822 | none |
| `FuzzParseCookie` (`session`) | `0e2f8ad` | M6 | 2026-12-07 17:36 | 12 h | 2 | 24 | 3,048,837,343 | none |
| `FuzzParseCookie` (`session`) | `e42c6af` | M5 Pro | 2026-12-09 20:05 | 8 h | 3 | 24 | 2,447,670,067 | none |
| `FuzzParseOTPAuth` (`totp`) | `e42c6af` | M5 Pro | 2026-12-09 20:05 | 5 min 50 s | 3 | 0.3 | 46,925,124 | one: an address the library wrote but could not read back (no panic, no leak); fixed on 2026-12-10, input kept in `totp/testdata/fuzz/FuzzParseOTPAuth/47f62bead4e99f4f` |

### Test corpora and checks

| Date | What | Result | Raw result |
|---|---|---|---|
| 2026-12-01 | Argon2id against `golang.org/x/crypto/argon2` v0.59.0 on 100,000 random inputs (`tools/compare`) | same output on every input | [results/compare-2026-12-01.txt](results/compare-2026-12-01.txt) |
| 2026-12-10 | OWASP ZAP 2.17.1 against `cmd/demo` (`tools/zap`) | no alert of high, medium or low risk | [results/zap-2026-12-10.txt](results/zap-2026-12-10.txt) |
| 2026-12-10 | speed of hashing and of a request with a valid session (`tools/bench`) | see the file | [results/bench-2026-12-10.txt](results/bench-2026-12-10.txt) |
| 2026-12-11 | evidence pack of the release: every requirement and every point of the standards with its tests and their result (`tools/evidence`) | 91 of 91 requirements accepted, each with a passing test | [results/evidence-v0.1.0.md](results/evidence-v0.1.0.md) |
