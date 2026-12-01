# Wymagania: proces i publiczne API

Status: przyjęte

Przyjęte w etapie 0 (2026-11-30): testy w `internal/project`.

| Id | Wymaganie |
|---|---|
| API-001 | Każde przyjęte wymaganie z `requirements/` ma co najmniej jeden test, który odwołuje się do niego wierszem `REQ:`; każde odwołanie `REQ:` wskazuje istniejące wymaganie. |
| API-002 | Moduł główny nie ma zależności: `go.mod` nie zawiera sekcji `require` ani `replace`, a biblioteka buduje się z `CGO_ENABLED=0`. |
| API-003 | Każdy punkt norm objęty kryterium K1 (ASVS 5.0.0 poziom 2: rozdziały V6 i V7 oraz wymagania CSRF; NIST SP 800-63B-4 w zakresie AAL1 i AAL2; Part 11 §11.300; Aneks 11 pkt 12) ma dokładnie jeden wiersz w `requirements/standards.md`, a wiersz wskazuje istniejące wymagania albo obowiązki wywołującego z `docs/caller-responsibilities.md`; każdy obowiązek jest wskazany przez co najmniej jeden wiersz. |
| API-004 | Publiczne API każdego pakietu jest równe wzorcowi `api/<pakiet>.txt`; zmiana wymaga świadomego odświeżenia wzorca i wpisu w ADR albo `docs/CHANGELOG.md`. |
| API-007 | Pakiety biblioteki importują własne pakiety modułu tylko zgodnie z mapą zależności w `internal/project/api_test.go` (zależności idą w dół, `docs/design.md`); każdy katalog z kodem Go poza `cmd/`, `tools/` i pakietami testów jest na liście pakietów biblioteki. |

Przyjęte w etapie 1 (2026-12-01), z pierwszym pakietem publicznym (`password`).

| Id | Wymaganie |
|---|---|
| API-005 | Każdy błąd i każdy wynik operacji ma stały kod (`Code…`), po angielsku; każdy kod jest w `docs/errors.md` i jest wywoływany w co najmniej jednym teście swojego pakietu. |
| API-006 | Każdy eksportowany identyfikator pakietu publicznego ma komentarz dokumentacyjny po angielsku, a każdy pakiet publiczny ma przykład `Example*`. |
