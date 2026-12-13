# goauthgo — instrukcje dla Claude Code

Projekt: uwierzytelnianie dla aplikacji webowych w Go renderowanych po stronie serwera, z kontami lokalnymi: hasła
(Argon2id), sesje, ochrona CSRF, ograniczanie prób i blokady, TOTP, odzyskiwanie hasła, ponowne uwierzytelnienie przed
podpisem elektronicznym, zdarzenia bezpieczeństwa dla ścieżki audytu. Projekt jest agnostyczny wobec odbiorców.

Reguły wspólne rodziny go*go są w `~/.claude/CLAUDE.md` (sekcja „Układ repozytoriów go*go” i następne) i nie są tu
powtarzane. Ten plik podaje to, co własne dla projektu.

**Stan 2026-12-11: wydanie `v0.1.0` (podpisany tag); etapy 0–9 zrobione po stronie biblioteki, zostaje odbiór w QMS i po nim `v1.0.0` (narzędzia, mapa norm, `password`, `store`, `memstore`, `sqlstore`,
`storetest`, `session`, `csrf`, `httpauth`, `throttle`, `totp`, `event`, `flow` z logowaniem, drugim składnikiem,
kontami, zmianą i resetem hasła oraz ponownym uwierzytelnieniem, osobny moduł `adapters/gosigngo`,
`cmd/demo`, `tools/compare`, `tools/pwlist`, `tools/pgtest`; z etapu 9: katalog ataków `internal/attack`,
`tools/bench`, `tools/evidence`, lista i limit sesji, polityka wymaganego drugiego składnika, mapa norm przyjęta,
91 z 91 wymagań przyjętych, skan ZAP bez ostrzeżeń wysokich i średnich, test w Chrome `tools/e2e`); kampania trzech fuzzerów na commicie `0e2f8ad`
skończyła się na M6 bez znalezisk (`docs/fuzzing.md`); kampania na `e42c6af` (M5 Pro, 2026-12-09) dała trzy fuzzery bez znalezisk i jedno znalezisko
`FuzzParseOTPAuth`, poprawione 2026-12-10; pełna kampania tego fuzzera na `878de5a` (M5 Pro, 2026-12-10, 24 h rdzenia) skończyła się bez znalezisk; `FuzzParseCookie` powtórzony 2026-12-11 na `a7c7b64` bez znalezisk, bo `session` zmienił się w etapie 9. Zmiana kodu pakietu z fuzzerem zeruje jego licznik K5: przed wydaniem porównaj `git diff <commit kampanii> HEAD -- <pakiet>`.**
ADR 0001 potwierdzony przez właściciela 2026-12-10; ADR 0003 (2026-12-01) rozstrzyga pytania 7–9, ADR 0004 pytania 5 i 12,
ADR 0005 pytanie 2, ADR 0006 pytanie 11, ADR 0007 pytanie 13; ADR 0008 pytania 6 i 14 (bez wygasania i bez historii haseł), ADR 0009 pytania 15 i 16 (`tools/zap`, `tools/e2e`); ADR 0010 pytanie 10 (bez pieprzu); ADR 0011 pytania 3 i 4 (WebAuthn po v1, nagłówki bezpieczeństwa ustawia aplikacja, `CR-020`); pytań otwartych nie ma. Zacznij od
`README.md`, potem `docs/adr/0001-scope-and-acceptance.md`, `docs/design.md`, `docs/roadmap.md`,
`docs/provenance.md` i `docs/adr/open-questions.md`.

## Po co i w jakim układzie

- Pierwszy odbiorca: nasz system zarządzania jakością (QMS.Studio, prywatne `../QMS.Studio`). Jego wymagania (stan
  2026-11-30):
  - ADR 0015: v1 bez SSO, konta lokalne; logowanie adresem e-mail; **e-mail jest danymi logowania, nie tożsamością**
    (niezmienny identyfikator konta; zmiana adresu bez utraty historii; konta się nie usuwa, tylko dezaktywuje; adres
    dezaktywowanego konta nie przechodzi na nową osobę bez jawnej decyzji administratora ze zdarzeniem); odzyskiwanie
    hasła e-mailem, a bez SMTP reset przez administratora z wymuszoną zmianą hasła; Argon2id; opcjonalnie TOTP;
  - `docs/architecture.md` pkt 5 i 6: podpis wymaga ponownego podania hasła (i TOTP, jeśli włączone) w tej samej
    sesji, nieudane próby logowane; ciasteczka `HttpOnly/Secure/SameSite`, CSRF (HTMX), limity prób logowania,
    wylogowanie po bezczynności (parametr konfiguracji), rejestr logowań w ścieżce audytu;
  - Part 11 §11.300 (kontrola identyfikatorów i haseł, wykrywanie i zgłaszanie prób nieuprawnionego użycia),
    Aneks 11 pkt 12;
  - istniejące hasze z `../controls/gopasshashgo` (format PHC `$argon2id$v=19$m=…,t=…,p=…$sól$skrót`, dziś przez
    `golang.org/x/crypto/argon2`) muszą się weryfikować bez zmiany i przechodzić na nowe parametry przy logowaniu.
- Sąsiedzi w rodzinie: `../gosigngo` definiuje interfejs `Reauthenticator`, który `goauthgo` realizuje (adapter
  w `goauthgo`, bez importu w drugą stronę); `../gobarcodego` (QR do zapisu TOTP rysuje aplikacja);
  `../controls/gomailergo` (wysyłka wiadomości przez interfejs wywołującego). Wzór układu: `../gozipgo`, `../goxsdgo`.

## Kryteria gotowości (skrót ADR 0001)

| # | Kryterium | Gdzie mierzone | ROADIE |
|---|---|---|---|
| K1 | OWASP ASVS (wersja przypięta w ADR) poziom 2, rozdziały uwierzytelniania i sesji oraz wymagania CSRF: każde wymaganie zrealizowane z testem albo jawnie przypisane wywołującemu w `docs/caller-responsibilities.md`; to samo dla NIST SP 800-63B-4 (AAL1 i AAL2) i Part 11 §11.300 | `TestStandardsCoverage` | R |
| K2 | wektory: RFC 9106 (Argon2), RFC 7693 (BLAKE2b), RFC 4226 i 6238 (HOTP, TOTP); wszystkie hasze z korpusu `gopasshashgo` weryfikują się; Argon2id zgodny z `x/crypto/argon2` (czarna skrzynka) na ≥ 10⁵ losowych wejść | `TestVectors`, `tools/compare` | R |
| K3 | katalog ataków: zgadywanie haseł i credential stuffing (ograniczenie na konto i na adres), wyliczanie kont (identyczne odpowiedzi i czas w granicy zmierzonej tolerancji), utrwalenie sesji, CSRF (żądanie z innej witryny odrzucone, HTMX przechodzi), powtórzenie kodu TOTP, ponowne użycie tokenu resetu, kradzież ciasteczka po wylogowaniu, wyczerpanie zasobów przez kosztowne haszowanie; skan OWASP ZAP (czarna skrzynka) aplikacji demonstracyjnej bez ostrzeżeń wysokich i średnich | `TestAttackCatalog`, `tools/zap` | I |
| K4 | każde wymaganie z `requirements/` ma test; publiczne API zgodne z zapisanym wzorcem | `TestRequirementsCovered`, `TestAPISnapshot` | R |
| K5 | fuzzing ≥ 24 h łącznie bez paniki (ciasteczka, napisy PHC, adresy `otpauth`, formularze) | `FuzzParse*` | I |
| K6 | bezpieczne domyślnie: hasła, kody i tokeny nigdy w logach, błędach ani zdarzeniach (test przechwytuje); w magazynie tylko skróty tokenów sesji i resetu; porównania w czasie stałym; brak sieci w bibliotece | `TestSecretsNeverLeak`, `TestNoIOImports` | I |
| K7 | wydajność: parametry Argon2id skalibrowane i zapisane z pomiarem (czas i pamięć na typowym serwerze); ograniczenie równoległych haszowań; obsługa żądania z ważną sesją < 50 µs bez magazynu | `tools/bench` | E |
| K8 | odbiorca: aplikacja demonstracyjna `cmd/demo` (net/http + HTMX) przechodzi testy e2e; QMS loguje, wylogowuje po bezczynności i ponownie uwierzytelnia przed podpisem przez `gosigngo` | e2e, u odbiorcy | D |
| K9 | pakiet dowodów: wymagania i normy → testy → wynik ostatniego przebiegu | `tools/evidence` | R |

## Jak pracujemy

- etapy z `docs/roadmap.md`; **następny krok: odbiór w QMS (K8), potem `v1.0.0`** (pakiet dowodów na commicie przygotowania wydania, tag na commicie, który go dodaje); nowe operacje trafiają
  do `flow`, dane do `store` (ADR 0005), każda operacja zgłasza zdarzenie (`docs/events.md`); htmx 4 dziedziczy atrybuty tylko z dopiskiem `:inherited` (znalezisko etapu 4);
  każdy etap, który dodaje dane do magazynu, dodaje interfejs w `store`, przypadki w `storetest`, implementację
  w `memstore` i `sqlstore` oraz migrację (ADR 0005);
- przed testami: `go -C tools/fetch run . -root ../..` (bez pobranych danych testy wektorów i `TestStandardsCoverage`
  kończą się błędem); po zmianie Argon2id: `go -C tools/compare run . -n 100000`;
  po zmianie `store`, `sqlstore` albo `storetest`: `go -C tools/pgtest test ./...` (pobiera PostgreSQL do
  `out/pgtest`; wersja przez `GOAUTHGO_PG_VERSION=16|17|18`);
  po zmianie źródła listy haseł: `go -C tools/pwlist run . -root ../..`;
  po zmianie `flow` albo `session`: `go -C adapters/gosigngo test ./...` (pobiera `gosigngo v0.1.0`; bibliotekę bierze z tego drzewa przez `replace`; po zmianie API `ceremony` w `gosigngo` podnieś wersję w `adapters/gosigngo/go.mod`)
  i `go test ./internal/attack`; po zmianie parametrów Argon2id albo pośrednika: `go -C tools/bench run .`;
  po zmianie `cmd/demo`, `httpauth` albo `csrf`: `go -C tools/e2e test ./...` (Chrome) i `go -C tools/zap run . -root ../..`
  (ok. 5 min; pierwszy raz pobiera ok. 340 MB do `out/zap`);
  pakiet dowodów: `go -C tools/evidence run . -root ../.. -postgres -browser -out ../../out/evidence/evidence.md`;
- najpierw test (wektor, wymaganie ASVS, scenariusz ataku), potem kod;
- repozytorium `github.com/polestorm/goauthgo` (założone 2026-12-01, publiczne od 2026-12-13, ADR 0013); commit i push tylko na prośbę.

Odstępstwa od układu rodziny: README bez tabeli porównania z konkurencją i bez `docs/methodology.md` (ADR 0012);
dziennik pojedynczych przebiegów fuzzingu jest w `docs/fuzzing.md`, a dziennik wydań w `docs/test-log.md`.

Zasady własne projektu:
- **czysty rodowód** (`docs/provenance.md`): nie czytaj, nie kopiuj i nie przenoś kodu bibliotek uwierzytelniania
  i sesji (authboss, gorilla/sessions, alexedwards/scs, gorilla/csrf, justinas/nosurf, pquerna/otp, golang.org/x/crypto
  argon2 i blake2b, Devise, Django auth, Spring Security i podobnych). Wolno je uruchamiać jako czarną skrzynkę;
- **biblioteka nie dotyka sieci ani systemu plików**; poczta, magazyn sesji i kont przez interfejsy wywołującego;
  domyślny magazyn w pamięci tylko do testów i demo;
- tam, gdzie biblioteka standardowa daje mechanizm wyznaczony specyfikacją (np. `net/http.CrossOriginProtection`
  od Go 1.25, `crypto/hmac`, `crypto/rand`), używamy go i sprawdzamy testami, zamiast pisać własny;
- **żadnych danych prywatnych w repozytorium**; konta i hasła testowe generowane w testach.
