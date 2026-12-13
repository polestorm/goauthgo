# Plan

Szacunki z 2026-11-30, w godzinach pracy z asystentem; ADR 0001 potwierdzony przez właściciela 2026-12-10.

| Etap | Zakres | Szacunek | Stan |
|---|---|---|---|
| 0 | infrastruktura: `tools/fetch` (wektory RFC, lista haseł), mapa ASVS/NIST/Part 11 → wymagania (`requirements/standards.md`), test pokrycia, szkielet fuzzingu, `cmd/demo`, wzorzec API | 4–6 h | zrobiony 2026-11-30, poza listą haseł (pytanie 5) |
| 1 | Argon2id i BLAKE2b (pytanie 1), format PHC, zgodność z `gopasshashgo`, `tools/compare` z `x/crypto` | 6–9 h | zrobiony 2026-12-01 |
| 2 | polityka haseł, lista zakazanych, przehaszowanie, ograniczenie równoległości | 4–6 h | zrobiony 2026-12-01 |
| 3 | sesje, ciasteczka, magazyn (interfejsy, `memstore`, `sqlstore` według ADR 0005) | 6–9 h | zrobiony 2026-12-04 |
| 4 | CSRF i pośrednik `httpauth` (HTMX) | 3–5 h | zrobiony 2026-12-04 |
| 5 | ograniczanie prób, blokady, brak wyliczania kont | 4–6 h | zrobiony 2026-12-07 |
| 6 | TOTP i kody zapasowe | 4–6 h | zrobiony 2026-12-07 |
| 7 | reset hasła, operacje administratora, ponowne przypisanie adresu, zdarzenia | 4–6 h | zrobiony 2026-12-07 |
| 8 | ponowne uwierzytelnienie i adapter `gosigngo` | 2–3 h | zrobiony 2026-12-08 |
| 9 | utwardzanie i odbiór: katalog ataków, ZAP, fuzzing, kalibracja Argon2id, pakiet dowodów | 5–8 h | zrobiony 2026-12-10 po stronie biblioteki; wydany jako `v0.1.0` 2026-12-11; zostaje odbiór w QMS (K8, u odbiorcy), po nim `v1.0.0` |
| | **razem** | **42–64 h** | |

## Etap 9: co powstało (stan 2026-12-10)

- Katalog ataków K3: `internal/attack` (`TestAttackCatalog`, 13 scenariuszy przez HTTP na całym stosie), opis
  w `docs/attacks.md`.
- K6: `TestSecretsNeverLeak` i `TestStoreHoldsNoSecrets` (scenariusz przez wszystkie operacje z sekretami),
  testy repozytorium dla porównań w czasie stałym, zegara i losowości; `flow.Credentials`, `flow.Enrollment`
  i `flow.ResetMessage` wypisane przez `fmt` dają stałe słowo.
- K7: `tools/bench` i pomiar na darwin/arm64 oraz linux/amd64 (`docs/results/bench-2026-12-10.txt`); parametry
  domyślne Argon2id zostają (druga opcja RFC 9106).
- K9: `tools/evidence` składa pakiet dowodów z wymagań, mapy norm i wyniku `go test -json`.
- Pozostałe szkice wymagań: lista sesji konta i kończenie wybranej (`session.Manager.List`, `EndByID`,
  `flow.Sessions`, `flow.EndSession`), limit równoległych sesji (`session.Config.MaxPerAccount`,
  `RefuseOverLimit`), polityka „drugi składnik wymagany” (`flow.Config.RequireSecondFactor`,
  `Flow.EnrollmentRequired`), dokument `docs/throttling.md`. Mapa norm jest przyjęta.
- `cmd/demo` ma wszystkie strony: zmiana hasła, reset odnośnikiem (wypisywanym w dzienniku), lista sesji.
- Znaleziska etapu: adres `otpauth` nie do odczytania po zapisie (fuzzing, poprawione 2026-12-10); odmowa zmiany
  hasła w sesji nie zgłaszała zdarzenia (przebieg w przeglądarce, poprawione: `reauth-failed` ze szczegółem
  `password-change`).
- Skan OWASP ZAP: `tools/zap` (ADR 0009) pobiera ZAP 2.17.1 i Javę do `out/zap`, uruchamia demo po HTTPS
  i skanuje je zalogowany i niezalogowany. Wynik z 2026-12-10: bez ostrzeżeń wysokich, średnich i niskich
  (`docs/results/zap-2026-12-10.txt`); pierwszy przebieg znalazł brak nagłówka HSTS w demo, poprawiony.
- Test w przeglądarce: `tools/e2e` (ADR 0009, Chrome bez okna przez `chromedp`) przechodzi przez logowanie, HTMX,
  fałszerstwo z innej witryny, reset hasła, drugi składnik, listę sesji i wylogowanie.
- Czego nie ma: historii i wygasania haseł (wycofane z wersji 1, ADR 0008), aktywnego skanu formularzy z hasłem wewnątrz
  sesji (ADR 0009), skanu ZAP w CI (trwa 5 minut i pobiera 340 MB; biegnie lokalnie), odbioru w QMS (K8, po
  stronie odbiorcy). Pełna kampania `FuzzParseOTPAuth` po poprawce skończyła się 2026-12-10 bez znalezisk
  (`docs/fuzzing.md`).

## Etap 8: co powstało (2026-12-08)

- `flow.Reauthenticate`: ponowne podanie hasła (i kodu, gdy konto ma drugi składnik) w sesji żądania; po sukcesie
  nowy token sesji, oba limity czasu od nowa i znów działają operacje wymagające niedawnego uwierzytelnienia.
- `flow.ConfirmIdentity`: to samo sprawdzenie przed jedną czynnością (podpisem), bez zmiany sesji; `AllComponents`
  albo `OneComponent` (samo hasło, kolejne podpisy serii).
- Nieudane próby liczy licznik sesji, osobny od logowania; piąta z rzędu kończy sesję (`reauth-session-ended`).
- `flow.EndOtherSessions` (wymaga niedawnego uwierzytelnienia), `flow.SessionExpired` z hakiem
  `session.Config.Expired` (zdarzenie wygaśnięcia sesji), `session.Manager.Revoke`, `session.NewContext`
  i `session.FromContext` (pośrednik `httpauth` używa ich do przekazania sesji).
- Osobny moduł `adapters/gosigngo`: realizuje `ceremony.Reauthenticator` z `gosigngo`; test składa prawdziwy
  podpis przez `ceremony.Signer` z kontem, sesją i drugim składnikiem `goauthgo`.
- `cmd/demo`: formularz „Confirm it is you” (odnowienie sesji) i przykładowe potwierdzenie przed podpisem.
- Przyjęte wymagania: `REA-001`–`REA-005`, `SES-012`. Cztery nowe kody zdarzeń, jeden nowy kod błędu.
- Zmiany wobec szkiców: `REA-005` (wymiana tokenu) dotyczy tylko `Reauthenticate`, bo potwierdzenie przed
  podpisem nie ma odpowiedzi HTTP; limit prób z `REA-002` jest na sesję, nie na konto.
- Czego nie ma: moduł adaptera nie jest sprawdzany w CI, bo `gosigngo` jest repozytorium prywatnym bez wydanej
  wersji (wskazuje je `replace` na katalog obok; od 2026-12-13 adapter wymaga wydanego `gosigngo v0.1.0`
  i biegnie w CI); kod jednorazowy zużyty przy logowaniu nie zadziała przy
  podpisie w tym samym okresie 30 s (ochrona przed powtórzeniem jest wspólna); sesje usunięte przez `Sweep`
  nie dają zdarzenia wygaśnięcia; odbiór u odbiorcy (QMS z `gosigngo`, K8) należy do etapu 9 i do QMS.

## Etap 7: co powstało (2026-12-07)

- `event`: zdarzenia bezpieczeństwa ze stałymi kodami (`docs/events.md`); operacje `flow` zgłaszają je funkcji
  aplikacji przed zwróceniem wyniku, a błąd tej funkcji kończy operację błędem.
- `store.Resets`: tokeny resetu (skrót, konto, termin) w `memstore` i `sqlstore` (migracja 4), przypadki
  w `storetest`, także na równoczesne użycie jednego tokenu.
- `flow`, konta: `CreateAccount`, `SetAccountState`, `Unlock`, `ChangeLogin`, `ReassignLogin`.
- `flow`, hasła: `ChangePassword`, `RequirePasswordChange`, `ChangeRequiredPassword`; logowanie konta
  oznaczonego do zmiany hasła kończy się kodem `login-password-change-required`, bez sesji.
- `flow`, reset: `RequestReset` (wiadomość przez funkcję aplikacji, ta sama odpowiedź dla każdego loginu),
  `IssueReset` (administrator), `ResetPassword` (wymaga drugiego składnika, jeśli konto go ma).
- `session.Session.ID` (odniesienie do sesji w zdarzeniach) i `session.Manager.Discard`; `throttle.Limiter.Count`.
- Przyjęte wymagania: `EVT-001`–`EVT-005`, `ACC-001`–`ACC-006`, `RST-001`–`RST-006`, `PWD-009`, `PWD-010`,
  `SES-011`.
- Zmiana wobec szkicu `RST-005`: zamiast losowego hasła tymczasowego administrator wydaje jednorazowy token,
  którym właściciel sam ustawia hasło; nie ma wtedy hasła znanego dwóm osobom.
- Czego nie ma: zdarzenia wygaśnięcia sesji i odrzucania sesji konta nieaktywnego przy każdym żądaniu
  (`SES-012`; sesje takiego konta są kończone w chwili zmiany stanu), listy sesji z zakończeniem wybranej
  (`SES-007`), limitu równoległych sesji (`SES-010`), polityki „drugi składnik wymagany” (`MFA-010`), historii
  haseł (`PWD-014`), stron zmiany hasła i resetu w `cmd/demo`. `ReassignLogin` wykonuje dwie zmiany w magazynie
  po kolei, nie w jednej transakcji; przy awarii między nimi próbuje przywrócić stan. `RequestReset` wysyła
  wiadomość tylko dla istniejącego konta, więc czas odpowiedzi zależy od tego, jak szybko aplikacja oddaje
  wiadomość do wysyłki (zalecana kolejka).

## Etap 6: co powstało (2026-12-07)

- `totp`: HOTP i TOTP (RFC 4226, RFC 6238; SHA-1, SHA-256, SHA-512; 6 albo 8 cyfr), sprawdzanie kodu w oknie
  w czasie stałym, sekret 160 bitów, adres `otpauth://` (budowanie i odczyt), `FuzzParseOTPAuth`. Wektory obu RFC
  są wycinane z pobranych tekstów.
- `store.Factors`: generator TOTP konta (z okresem ostatnio przyjętego kodu) i skróty kodów zapasowych;
  implementacja w `memstore` i `sqlstore` (migracja 3: `goauthgo_totp`, `goauthgo_backup_codes`), przypadki
  w `storetest`, także na równoczesne użycie jednego kodu.
- `flow`: `Login` przyjmuje `Credentials` z kodem i dla konta z potwierdzonym generatorem daje sesję dopiero po
  haśle i kodzie; `EnrollTOTP`, `ConfirmTOTP`, `NewBackupCodes`, `DisableTOTP`, `RemoveTOTP`, `SecondFactorOf`.
  Operacje na składniku wymagają uwierzytelnienia sprzed najwyżej 10 minut. Sekret można szyfrować funkcjami
  aplikacji (`Seal`, `Open`).
- `cmd/demo`: zapis aplikacji uwierzytelniającej, kody zapasowe, logowanie z kodem, wyłączenie.
- Przyjęte wymagania: `MFA-001`–`MFA-009`, `THR-006`. Nowe pytanie otwarte 13 (domyślne okno kodu wobec ASVS
  V6.5.5).
- Czego nie ma: zdarzeń dla ścieżki audytu (etap 7), polityki „drugi składnik wymagany” (`MFA-010`, etap 7),
  operacji ponownego uwierzytelnienia (etap 8; dziś wymóg niedawnego uwierzytelnienia spełnia ponowne
  logowanie), rysowania kodu QR (aplikacja, np. `gobarcodego`). Logowanie z kodem wymaga podania hasła i kodu
  w jednym żądaniu, więc formularz pyta o hasło drugi raz. Kod zapasowy ma 24 znaki: jest długi do przepisania,
  ale dzięki temu wystarcza zwykły skrót. `FuzzParseOTPAuth` miał tylko lokalny przebieg sprawdzający (60 s,
  2 procesy, bez znalezisk).

## Etap 5: co powstało (2026-12-07)

- `store.Attempts`: liczniki nieudanych prób z zamianą warunkową (compare and swap) i znacznikiem blokady;
  implementacja w `memstore` i `sqlstore` (migracja 2, tabela `goauthgo_attempts`), przypadki w `storetest`,
  test przejścia istniejącej bazy z wersji 1 na 2 w `tools/pgtest`.
- `throttle`: licznik na składnik loginu (3 darmowe próby, opóźnienia 30 s do 1 h, blokada przy 100) i na adres
  klienta (10 darmowych, 5 s do 15 min, bez blokady, wygasa po 30 min). Próba jest liczona przed sprawdzeniem
  hasła. Magazyn dostaje tylko skróty SHA-256 kluczy.
- `flow`: `Login` (ograniczanie prób, wyszukanie konta, weryfikacja, przehaszowanie, sesja) i `Logout`; jednakowa
  odpowiedź i jedno haszowanie dla każdej przyczyny odmowy. `cmd/demo` loguje przez `flow.Login`.
- Pomiar czasu odpowiedzi (darwin/arm64, Argon2id m=8 MiB, t=1, p=1, mediana z 21, z detektorem wyścigów):
  konto istniejące 34,3 ms, login bez konta 35,0 ms, stosunek 0,98 (`go test -race -run TestUniformTiming -v ./flow`).
- Przyjęte wymagania: `THR-001`–`THR-005`, `PWD-015`.
- Czego nie ma: zdarzeń dla ścieżki audytu i powiadomień (Part 11 §11.300(d), etap 7), obsługi wymuszonej zmiany
  hasła przy logowaniu (`PWD-009`, etap 7), liczników dla TOTP i resetu (`THR-006`, etapy 6–8). Próba, której
  hasher nie przyjął z braku miejsca (`login-busy`), zostaje policzona. Liczniki są według loginu, więc zmiana
  loginu konta zaczyna licznik od nowa.

## Etap 4: co powstało (2026-12-04)

- `csrf`: kontrola pochodzenia przez `net/http.CrossOriginProtection` i token związany z sesją (pole formularza
  albo nagłówek), z limitem rozmiaru czytanego formularza; `FuzzParseForm`.
- `session.Session.CSRFToken`: token wyprowadzany z tokenu sesji (HMAC-SHA-256), bez zapisu w magazynie.
- `httpauth`: pośrednik dla całej aplikacji (sesja w kontekście żądania, odmowa 403 dla żądań sfałszowanych,
  503 przy awarii magazynu) i `Require` dla stron zalogowanych, z odpowiedzią `HX-Redirect` dla HTMX.
- `cmd/demo`: logowanie hasłem, sesja, strona konta z przyciskiem HTMX, wylogowanie. `htmx.min.js` (4.0.2)
  pobiera `tools/fetch` (ADR 0006).
- Sprawdzenie w przeglądarce (Chrome, `http://127.0.0.1`, 2026-12-04, ręcznie, bez zapisanego skryptu):
  logowanie, dwa żądania HTMX z tokenem, ciasteczko niewidoczne dla skryptu, po wylogowaniu żądanie HTMX
  przenosi na stronę logowania. Znalezisko: htmx 4 nie dziedziczy atrybutów domyślnie, więc token w `<body>`
  wymaga zapisu `hx-headers:inherited`; z samym `hx-headers` każde żądanie HTMX dostawało 403.
- Przyjęte wymagania: `CSRF-001`, `CSRF-003`, `CSRF-004`.
- Czego nie ma: tokenu dla żądań bez sesji (formularz logowania chroni tylko kontrola pochodzenia), tokenu
  w formularzach wieloczęściowych bez nagłówka (biblioteka nie parsuje takich treści, bo zapisywałaby pliki na
  dysk), automatycznego testu w przeglądarce (K8, etap 9), `CSRF-002` (operacje biblioteki, od etapu 5),
  kampanii fuzzingu `FuzzParseForm` (lokalny przebieg sprawdzający 45 s, bez znalezisk).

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
