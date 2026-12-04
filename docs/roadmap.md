# Plan

Szacunki z 2026-11-30, w godzinach pracy z asystentem; do potwierdzenia razem z ADR 0001.

| Etap | Zakres | Szacunek | Stan |
|---|---|---|---|
| 0 | infrastruktura: `tools/fetch` (wektory RFC, lista haseł), mapa ASVS/NIST/Part 11 → wymagania (`requirements/standards.md`), test pokrycia, szkielet fuzzingu, `cmd/demo`, wzorzec API | 4–6 h | zrobiony 2026-11-30, poza listą haseł (pytanie 5) |
| 1 | Argon2id i BLAKE2b (pytanie 1), format PHC, zgodność z `gopasshashgo`, `tools/compare` z `x/crypto` | 6–9 h | zrobiony 2026-12-01 |
| 2 | polityka haseł, lista zakazanych, przehaszowanie, ograniczenie równoległości | 4–6 h | zrobiony 2026-12-01 |
| 3 | sesje, ciasteczka, magazyn (interfejsy, `memstore`, `sqlstore` według ADR 0005) | 6–9 h | zrobiony 2026-12-04 |
| 4 | CSRF i pośrednik `httpauth` (HTMX) | 3–5 h | — |
| 5 | ograniczanie prób, blokady, brak wyliczania kont | 4–6 h | — |
| 6 | TOTP i kody zapasowe | 4–6 h | — |
| 7 | reset hasła, operacje administratora, ponowne przypisanie adresu, zdarzenia | 4–6 h | — |
| 8 | ponowne uwierzytelnienie i adapter `gosigngo` | 2–3 h | — |
| 9 | utwardzanie i odbiór: katalog ataków, ZAP, fuzzing, kalibracja Argon2id, pakiet dowodów | 5–8 h | — |
| | **razem** | **42–64 h** | |

## Etap 3: co powstało (2026-12-04)

- `store`: rekordy konta i sesji, interfejsy `Accounts` i `Sessions`, błędy ze stałymi kodami. Kont się nie
  usuwa; sesja jest zapisana pod skrótem SHA-256 tokenu.
- `memstore` (pamięć, do testów i demo), `sqlstore` (PostgreSQL przez `database/sql`, migracje, tabele
  `goauthgo_*`) i `storetest`: wspólne testy zgodności, także na równoczesne wywołania (ADR 0005).
- `tools/pgtest`: osobny moduł, który uruchamia `storetest` i testy migracji na prawdziwym PostgreSQL 16, 17 i 18
  ze sterownikami pgx i lib/pq. Lokalnie pobiera i startuje PostgreSQL w `out/pgtest`; w CI łączy się z kontenerem.
- `session`: token 256 bitów, ciasteczko `__Host-` (`Secure`, `HttpOnly`, `SameSite`), limit bezczynności
  i bezwzględny egzekwowane na serwerze, nowy token po zalogowaniu i ponownym uwierzytelnieniu, wylogowanie,
  kończenie sesji konta i wszystkich sesji, sprzątanie wygasłych; `FuzzParseCookie`.
- Przyjęte wymagania: `SES-001`–`SES-006`, `SES-008`, `SES-009`, `ACC-007`, `STO-001`–`STO-004`.
- Czego nie ma: listy sesji konta z zakończeniem wybranej (`SES-007`), limitu równoległych sesji (`SES-010`),
  odrzucania sesji konta nieaktywnego i zdarzeń (`SES-012`, etap 7), pomiaru `SES-013` (etap 9), logiki kont
  (normalizacja identyfikatora logowania, stany; etap 7), przepływu logowania z przehaszowaniem (`PWD-015`).
  Magazyn dostanie liczniki prób, TOTP i tokeny resetu w etapach 5–7. Kampanii fuzzingu `FuzzParseCookie` jeszcze
  nie było (lokalny przebieg sprawdzający 45 s, 2 procesy, bez znalezisk; nie liczy się do K5).

## Etap 2: co powstało (2026-12-01)

- `password.Policy` i `Subject`: minimalna długość 15 znaków (8 przy drugim składniku), liczona w punktach kodowych;
  konfiguracja może ją tylko podnieść; bez reguł składu. Odrzucenie ma kod z przyczyną.
- Lista zakazanych: osadzony plik `password/common.txt` (10 000 haseł, 91 393 bajty), słowa kontekstowe
  i słowa konta, opcjonalny zbiór haseł wyciekłych jako funkcja wywołującego. Porównywane jest całe hasło, bez
  względu na wielkość liter. Źródło: SecLists (licencja MIT), przypięty commit i suma w `testdata/sources.json`;
  `tools/pwlist` odtwarza plik bajt w bajt (`TestCommittedListReproducible`).
- `NeedsRehash`: rozpoznanie skrótu o parametrach innych niż bieżące, bez haszowania. Samo przehaszowanie po
  logowaniu i zapis to przepływ logowania (`PWD-015`, etap 3 i dalej), bo wymaga konta i magazynu.
- `Hasher`: limit równoległych haszowań z czasem oczekiwania i kodem `hasher-busy`; miejsce na funkcję
  normalizującą od wywołującego (ADR 0004 pkt 1).
- Granica 1024 bajtów dotyczy ustawiania hasła (`Hash`, `Policy.Check`). `Verify` jej nie ma: test korpusu
  `gopasshashgo` pokazał, że inaczej hasz hasła dłuższego niż granica przestałby się weryfikować.
- Przyjęte wymagania: `PWD-004`, `PWD-005`, `PWD-006`, `PWD-008`, `PWD-011`; nowy szkic `PWD-015`.
- Czego nie ma: wymuszonej zmiany hasła, zmiany hasła z podaniem bieżącego, historii haseł (`PWD-009`, `PWD-010`,
  `PWD-014`: wymagają konta, etapy 3 i 7), kalibracji (`PWD-012`, etap 9), decyzji o pieprzu (pytanie 10).

## Etap 1: co powstało (2026-12-01)

- `internal/blake2b`: BLAKE2b z RFC 7693 (klucz opcjonalny, skrót 1–64 bajtów). Testy: przykład z dodatku A, test
  własny z dodatku E, tabela SIGMA porównana z tekstem RFC, wektor początkowy wyliczony z definicji.
- `internal/argon2`: Argon2 w wersji 0x13 z RFC 9106 (Argon2d, Argon2i, Argon2id; sekret i dane dodatkowe; pasy
  liczone równolegle). Testy: trzy wektory z pkt 5 ze skrótem wstępnym i słowami pamięci po każdym przebiegu,
  przykład z sekretem ze specyfikacji napisów PHC.
- `password`: pierwszy pakiet publiczny. `Hash`, `Verify`, `Params`, `DefaultParams` (druga opcja zalecana RFC 9106
  pkt 4: 64 MiB, 3 przebiegi, 4 pasy; kalibracja `PWD-012` w etapie 9), błędy ze stałymi kodami (`docs/errors.md`),
  parser kanonicznej postaci PHC z granicami parametrów, `FuzzParsePHC`.
- `tools/compare`: porównanie z `golang.org/x/crypto/argon2` v0.59.0 jako czarną skrzynką. Wynik:
  `docs/results/compare-2026-12-01.txt` (100 000 losowych wejść, 0 różnic; czasy obu implementacji dla pięciu
  zestawów parametrów). Narzędzie zapisuje też korpus `password/testdata/gopasshashgo.txt`: 48 haszy w formacie
  `gopasshashgo` liczonych przez `x/crypto`, dla haseł wyliczanych funkcją `testkit.CorpusPassword`.
- Przyjęte wymagania: `PWD-001`–`PWD-003`, `PWD-007`, `API-005`, `API-006`, `SAFE-001`. ADR 0003 (pytania 7–9).
- Znalezisko: dekoder Base64 biblioteki standardowej pomija znaki CR i LF, więc parser przyjmował napis z nowym
  wierszem w środku soli jako drugi zapis tego samego hasza. Wykrył to test odrzuceń; parser sprawdza teraz alfabet
  przed dekodowaniem.
- Pytanie 12 (normalizacja NFC bez `x/text`) i pytanie 5 (lista haseł) rozstrzyga ADR 0004.
- Czego nie ma: kampanii fuzzingu (czeka na pierwszy commit, bo paczka i dziennik są podpisywane commitem; lokalnie
  przeszedł przebieg sprawdzający 60 s, 7,3 mln wykonań, bez znalezisk), pomiaru na linux/amd64, kalibracji
  parametrów.

## Etap 0: co powstało (2026-11-30)

- `tools/fetch` i `testdata/sources.json`: teksty RFC 9106, 7693, 4226, 6238 oraz wykaz wymagań ASVS 5.0.0, każdy
  plik z sumą SHA-256. Lista haseł popularnych trafi do manifestu w etapie 2 (ADR 0004 pkt 2).
- `requirements/standards.md`: 114 wierszy dla 108 punktów norm wymaganych przez K1 (60 wymagań ASVS, 39 rozdziałów
  NIST SP 800-63B-4, 5 liter §11.300, 4 punkty Aneksu 11) i jednego dodatkowego (ASVS V11.4.2);
  `docs/caller-responsibilities.md`: 19 obowiązków wywołującego. Mapa i wymagania, na które wskazuje, są szkicami.
- `requirements/*.md`: 86 wymagań, z czego 6 przyjętych (proces: `API-001`–`API-004`, `API-007`, `SAFE-007`).
- `internal/project`: `TestStandardsCoverage` (K1), `TestRequirementsCovered`, `TestAPISnapshot`, `TestNoDependencies`,
  `TestNoIOImports`, `TestErrorCatalog`, `TestExportedDocumented`, `TestNoPrivatePaths`. Listy pakietów są puste do
  etapu 1, więc cztery ostatnie na razie niczego nie sprawdzają.
- `tools/fuzz` i `docs/fuzzing.md`: narzędzie kampanii; binarki paczki budowane z `-fuzz=Fuzz`.
- `cmd/demo`: szkielet aplikacji (strona główna, `/healthz`, trasy kolejnych etapów z odpowiedzią 501,
  `CrossOriginProtection`, nagłówki bezpieczeństwa) z testami.

Liczby pochodzą z wyniku `go test ./internal/project -v` na drzewie roboczym z 2026-11-30 (repozytorium nie ma
jeszcze commita).
