# Zmiany

Każdy wpis: wersja, data, klasa wpływu (format danych / zachowanie / dokumentacja), dotknięte wymagania.

## Niewydane

- 2026-11-30: plan projektu (ADR 0001 jako propozycja), bez kodu.
- 2026-11-30: etap 0 (dokumentacja i narzędzia, bez kodu biblioteki): manifest danych testowych i `tools/fetch`,
  mapa norm `requirements/standards.md` z testem `TestStandardsCoverage`, szkice wymagań, obowiązki wywołującego,
  testy repozytorium w `internal/project`, `tools/fuzz`, szkielet `cmd/demo`. Dotknięte wymagania: `API-001`–`API-004`,
  `API-007`, `SAFE-007` (przyjęte).
- 2026-12-01: ADR 0003 (AAL2 z wyjątkiem `CR-013`, token CSRF domyślnie, hasło bez normalizacji domyślnie).
  Klasa: zachowanie (planowane). Dotknięte wymagania: `CSRF-003`, `PWD-007` (szkice).
- 2026-12-01: etap 1. Nowy pakiet publiczny `password` (`Hash`, `Verify`, `Params`, `DefaultParams`, `Error`,
  `Code` i pięć kodów; wzorzec `api/password.txt`), wewnętrzne `internal/argon2` i `internal/blake2b`, narzędzie
  `tools/compare`. Klasa: format danych (napis PHC Argon2id w wersji 19, zgodny z haszami `gopasshashgo`)
  i zachowanie. Dotknięte wymagania: `PWD-001`–`PWD-003`, `PWD-007`, `API-005`, `API-006`, `SAFE-001` (przyjęte).
- 2026-12-01: ADR 0004 (normalizacja przez funkcję wywołującego; lista haseł popularnych osadzona w binarce).
- 2026-12-01: etap 2. Pakiet `password`: `Policy`, `Subject`, `IsCommon`, `NeedsRehash`, `Hasher`, `Config`,
  `NewHasher`, stałe `MinLength`, `MinLengthMultiFactor`, `MaxLength`, `DefaultMaxWait` i sześć nowych kodów
  (`password-too-short`, `password-too-long`, `password-context`, `password-common`, `password-breached`,
  `hasher-busy`); plik `password/common.txt` i narzędzie `tools/pwlist`. Klasa: zachowanie. `Hash` odrzuca teraz
  hasło dłuższe niż 1024 bajty (`password-too-long`); `Verify` nie ma granicy. Dotknięte wymagania: `PWD-004`,
  `PWD-005`, `PWD-006`, `PWD-008`, `PWD-011` (przyjęte), `PWD-015` (nowy szkic).
