# Testy i pomiary

## Warstwy

| Warstwa | Gdzie | Co sprawdza |
|---|---|---|
| normy | `requirements/standards.md`, `docs/caller-responsibilities.md`, `TestStandardsCoverage` | ASVS L2, NIST SP 800-63B-4, Part 11 §11.300: wymaganie z testem albo obowiązek wywołującego (K1) |
| wektory | `testdata/fetched/`, `TestVectors` | RFC 9106, 7693, 4226, 6238; hasze `gopasshashgo` (K2) |
| porównanie | `tools/compare` (`x/crypto` jako czarna skrzynka) | Argon2id na losowych wejściach (K2) |
| ataki | `TestAttackCatalog` w `internal/attack`, opis w `docs/attacks.md` | K3: 13 scenariuszy przez HTTP na całym stosie, z zegarem pod kontrolą testu |
| skan | `tools/zap` (OWASP ZAP jako czarna skrzynka, ADR 0009), wyniki w `docs/results/zap-*.txt` | `cmd/demo` bez ostrzeżeń wysokich i średnich (K3) |
| wymagania | `TestRequirementsCovered`, `TestAPISnapshot` | K4 |
| magazyn | `storetest`, `tools/pgtest` | kontrakt magazynu w pamięci i na PostgreSQL 16–18 (ADR 0005) |
| odporność | `FuzzParse*`, `tools/fuzz`, `docs/fuzzing.md` | K5 (na stacji M5 Pro, M6 albo Synology, według reguł rodziny) |
| sekrety | `TestSecretsNeverLeak`, `TestStoreHoldsNoSecrets`, `TestNoIOImports`, `TestConstantTimeComparisons`, `TestClockComesFromConfig`, `TestRandomnessIsCryptographic` | K6 |
| e2e | testy HTTP `cmd/demo` oraz `tools/e2e` (Chrome bez okna, ADR 0009) | K8: logowanie, HTMX, fałszerstwo z innej witryny, reset hasła, drugi składnik, lista sesji, wylogowanie |
| dowody | `tools/evidence` | K9: wymagania i normy → testy → wynik przebiegu |
| wydajność | `tools/bench`, wyniki w `docs/results/bench-*.txt` | K7 |

## Pomiary

| Data | Commit | K1 | K2 | K3 | Uwagi |
|---|---|---|---|---|---|
| 2026-11-30 | brak (drzewo robocze przed pierwszym commitem) | mapa jest szkicem: 108 z 108 punktów ma wiersz, 0 ma przyjęte wymagania z testami | — | — | etap 0; `go test ./internal/project -run TestStandardsCoverage -v` po `go -C tools/fetch run . -root ../..` |
| 2026-12-01 | brak (drzewo robocze przed pierwszym commitem) | mapa nadal szkicem; 7 wymagań etapu 1 przyjętych z testami | wektory RFC 9106 pkt 5 (3 z 3, z wartościami pośrednimi), RFC 7693 dodatki A i E, przykład PHC; korpus `gopasshashgo` 48 z 48; `x/crypto/argon2` v0.59.0: 100 000 losowych wejść, 0 różnic | — | etap 1; `go test ./...` oraz `go -C tools/compare run . -n 100000` (ziarno 20261201, Apple M-series darwin/arm64, 10 rdzeni, Go 1.26.6); surowy wynik: `docs/results/compare-2026-12-01.txt` |
| 2026-12-01 | `032c24a` + drzewo robocze etapu 2 | mapa nadal szkicem; 18 z 87 wymagań przyjętych z testami (doszły `PWD-004`–`PWD-006`, `PWD-008`, `PWD-011`) | bez zmian w Argon2id; osadzona lista haseł: 10 000 pozycji, 91 393 bajty, odtwarzalna (`go -C tools/pwlist run . -root ../.. -check`) | — | etap 2; `go test ./internal/project -v` |
| 2026-12-04 | `c2a36a5` + drzewo robocze etapu 3 | mapa nadal szkicem; 31 z 91 wymagań przyjętych z testami (doszły `SES-001`–`SES-006`, `SES-008`, `SES-009`, `ACC-007`, `STO-001`–`STO-004`) | bez zmian | — | etap 3; `storetest` na `memstore` oraz na `sqlstore` z PostgreSQL 16.9, 17.5 i 18.3 (darwin/arm64, baza uruchomiona przez `tools/pgtest`, sterowniki pgx 5.13.0 i lib/pq 1.10.9): wszystkie przypadki przechodzą |
| 2026-12-04 | `84fe64c` + drzewo robocze etapu 4 | mapa nadal szkicem; 34 z 91 wymagań przyjętych z testami (doszły `CSRF-001`, `CSRF-003`, `CSRF-004`) | bez zmian | CSRF: żądanie z innej witryny odrzucone, HTMX z tokenem przechodzi (testy `csrf`, `httpauth`, `cmd/demo`; ręcznie w Chrome z htmx 4.0.2) | etap 4; katalog ataków `TestAttackCatalog` powstaje w etapie 9 |
| 2026-12-07 | `5edb34f` + drzewo robocze etapu 5 | mapa nadal szkicem; 40 z 91 wymagań przyjętych z testami (doszły `THR-001`–`THR-005`, `PWD-015`) | bez zmian | zgadywanie haseł i credential stuffing: opóźnienia i blokada na login, opóźnienia na adres; wyliczanie kont: jednakowa odpowiedź, mediany czasu 34,3 ms i 35,0 ms (stosunek 0,98; darwin/arm64, m=8 MiB, `-race`) | etap 5; `go test -race -run TestUniformTiming -v ./flow`; `storetest` i migracja z wersji 1 na 2 na PostgreSQL 16.9, 17.5 i 18.3 |
| 2026-12-07 | `bc40d29` + drzewo robocze etapu 6 | mapa nadal szkicem; 50 z 91 wymagań przyjętych z testami (doszły `MFA-001`–`MFA-009`, `THR-006`) | wektory RFC 4226 dodatek D (10 z 10) i RFC 6238 dodatek B (18 z 18: SHA-1, SHA-256, SHA-512) | powtórzenie kodu TOTP: odrzucone, także przy równoczesnych żądaniach (`storetest`) | etap 6; `storetest` z migracją 3 na PostgreSQL 16.9, 17.5 i 18.3 |
| 2026-12-07 | `8d45fd0` + drzewo robocze etapu 7 | mapa nadal szkicem; 70 z 91 wymagań przyjętych z testami (doszły `EVT-001`–`EVT-005`, `ACC-001`–`ACC-006`, `RST-001`–`RST-006`, `PWD-009`, `PWD-010`, `SES-011`) | bez zmian | ponowne użycie tokenu resetu: odrzucone, także przy równoczesnych żądaniach (`storetest`); kradzież ciasteczka po resecie: sesje konta zakończone | etap 7; `storetest` z migracją 4 na PostgreSQL 16.9, 17.5 i 18.3 |
| 2026-12-08 | `8d45fd0` + drzewo robocze etapów 7 i 8 | mapa nadal szkicem; 76 z 91 wymagań przyjętych z testami (doszły `REA-001`–`REA-005`, `SES-012`) | bez zmian | zgadywanie hasła w przejętej sesji: pięć nieudanych prób ponownego uwierzytelnienia kończy sesję, liczniki logowania właściciela bez zmian; podpis w cudzej sesji: adapter odrzuca żądanie, którego sesja nie jest sesją żądania | etap 8; podpis `gosigngo` (`3834ffd`) przez `adapters/gosigngo` w teście modułu adaptera |
| 2026-12-10 | `878de5a` + drzewo robocze etapu 9 | mapa norm przyjęta: 114 wierszy dla 108 punktów K1, 92 z wymaganiem biblioteki, 22 po stronie wywołującego; 91 z 92 wymagań przyjętych z testami (szkic: `PWD-014`) | bez zmian w Argon2id | `TestAttackCatalog`: 13 scenariuszy, wszystkie przechodzą (zgadywanie hasła przez dobę: najwyżej 40 z 86 400 prób dociera do skrótu; blokada dokładnie po 100; credential stuffing: najwyżej 30 z 3600 par na godzinę z jednego adresu; zgadywanie kodu: najwyżej 20 na godzinę); skanu ZAP nie było | etap 9; `go test ./...`, `go test ./internal/attack -v`, `go -C tools/evidence run . -root ../.. -postgres` |
| 2026-12-10 | `e9026b6` + drzewo robocze (druga część etapu 9) | 91 z 91 wymagań przyjętych z testami (`PWD-014` wycofane, ADR 0008) | bez zmian | skan OWASP ZAP 2.17.1 `cmd/demo`: 0 ostrzeżeń wysokich, 0 średnich, 0 niskich, 5 informacyjnych; aktywny skan 104 przebiegi reguł, 2941 żądań; demo zgłosiło w tym czasie 1035 nieudanych i 3 udane logowania (`docs/results/zap-2026-12-10.txt`). Pierwszy przebieg tego dnia dał jedno ostrzeżenie niskie (brak HSTS), poprawione w demo | `go -C tools/zap run . -root ../..`; `go -C tools/e2e test -count=3 ./...`: 3 z 3 przebiegów w Chrome przeszły, po 2,5 s |
| 2026-12-11 | `7eb0e61` + drzewo robocze (ADR 0010 i 0011) | mapa norm: 118 wierszy dla 113 punktów, w tym 108 wymaganych przez K1; 92 z wymaganiem biblioteki, 26 po stronie wywołującego; 20 obowiązków aplikacji (doszedł `CR-020` z czterema punktami ASVS V3.4 spoza K1); 91 z 91 wymagań przyjętych z testami | bez zmian | bez zmian | decyzje właściciela: bez „pieprzu”, WebAuthn po wersji 1, nagłówki bezpieczeństwa po stronie aplikacji; `go test ./internal/project -run TestStandardsCoverage -v` |

Czas Argon2id wobec `x/crypto` (ten sam przebieg, mediana z 5, darwin/arm64): własna implementacja jest wolniejsza
o 7–21 % zależnie od parametrów (np. m=64 MiB, t=3, p=4: 51,9 ms wobec 47,9 ms). To pomiar orientacyjny z maszyny,
na której pracowały inne procesy; kryterium K7 mierzy `tools/bench`.

K7, pomiar z 2026-12-10 (`go -C tools/bench run .`, drzewo robocze etapu 9 na commicie `878de5a`, surowy wynik
w `docs/results/bench-2026-12-10.txt`). Parametry domyślne Argon2id (64 MiB, 3 przebiegi, 4 pasma): mediana
jednego haszowania 29,8 ms na Apple M4 (darwin/arm64, 10 rdzeni, 15 pomiarów) i 160,7 ms na Synology DS224+
(linux/amd64, Celeron J4125, 4 rdzenie, 7 pomiarów); pamięć 64 MiB na haszowanie. Gdy naraz biegnie tyle haszowań,
ile jest rdzeni, wszystkie kończą się po 222 ms (M4, 10 naraz) i 614 ms (Celeron, 4 naraz). Parametry zostają:
to druga opcja RFC 9106, a na najsłabszej z mierzonych maszyn logowanie kosztuje 0,16 s. Żądanie z ważną sesją
bez czasu magazynu: 0,9 µs (M4) i 9,5–9,9 µs (Celeron), wobec granicy 50 µs. To pomiary z jednego przebiegu na
maszynach, które nie są serwerami produkcyjnymi; aplikacja powinna powtórzyć pomiar u siebie.

## Jak uruchomić

```sh
go -C tools/fetch run . -root ../..     # dane testowe (RFC, wykaz ASVS); bez nich TestStandardsCoverage kończy się błędem
gofmt -l . && go vet ./... && go test ./...
for tool in fetch fuzz compare pwlist bench evidence zap; do go -C tools/$tool vet ./... && go -C tools/$tool test ./...; done
go test ./internal/attack -v            # katalog ataków K3
go -C tools/e2e test ./...              # K8: demo w Chrome bez okna (wymaga Chrome albo Chromium)
go -C tools/zap run . -root ../.. -summary ../../docs/results/zap-<data>.txt   # K3: skan ZAP, ok. 5 min; pierwszy raz pobiera ok. 340 MB do out/zap
go -C tools/bench run .                 # K7: Argon2id i żądanie z sesją; wynik zapisujemy w docs/results/
go -C tools/evidence run . -root ../.. -postgres -browser -out ../../out/evidence/evidence.md   # K9: pakiet dowodów
go -C tools/pgtest test ./...          # sqlstore na PostgreSQL 18 pobranym do out/pgtest (GOAUTHGO_PG_VERSION=16|17|18;
                                       # GOAUTHGO_PG_DSN=postgres://… używa istniejącej bazy i kasuje w niej tabele goauthgo_*)
go -C tools/compare run . -n 100000    # pełne porównanie z x/crypto (K2), ok. pół minuty
go -C tools/pwlist run . -root ../.. -check   # osadzona lista haseł równa odtworzonej ze źródła
```
