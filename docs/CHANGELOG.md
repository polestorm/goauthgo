# Zmiany

Każdy wpis: wersja, data, klasa wpływu (format danych / zachowanie / dokumentacja), dotknięte wymagania.

## Niewydane

- 2026-12-13: moduł `adapters/gosigngo` wymaga wydanych wersji `gosigngo v0.1.0` (publiczne od 2026-12-12) i
  `goauthgo v0.1.0` zamiast katalogów na dysku, więc buduje się u odbiorcy; w repozytorium nadal bierze bibliotekę
  z tego samego drzewa (`replace`, którego Go u odbiorcy nie stosuje). Adapter biegnie w CI. Klasa: narzędzia
  i dokumentacja; kod biblioteki i adaptera bez zmian.
- 2026-12-13: README w stałym układzie rodziny, bez tabeli porównania z konkurencją (ADR 0012); nowy dziennik
  testów wydań `docs/test-log.md`. Klasa: dokumentacja.
- 2026-12-13: repozytorium publiczne (ADR 0013). Pierwszy przebieg CI po upublicznieniu, na commicie `41fde3e`,
  przeszedł w całości: testy na ubuntu i macOS, PostgreSQL 16, 17 i 18, zadanie `browser` i krok adaptera.
  Wersje `v0.1.0` biblioteki i adaptera pobierają się przez publiczne proxy z sumami zgodnymi z pobraniem
  bezpośrednim. Klasa: dokumentacja.
- 2026-12-13: prywatne zgłaszanie podatności włączone na GitHubie; README podaje, jak zgłosić. Klasa: dokumentacja.

## v0.1.0 (2026-12-11)

Pierwsze wydanie: etapy 0–9 planu po stronie biblioteki. Tag jest podpisany (tagi są podpisane od `v0.1.0`).
Wersja `v1.0.0` nastąpi po odbiorze u pierwszego odbiorcy (kryterium K8). Stan kryteriów w dniu wydania:

- K1, K4, K9: 91 z 91 wymagań przyjętych, mapa norm 118 wierszy, każdy z testem, który przeszedł; pakiet dowodów
  `docs/results/evidence-v0.1.0.md` powstał na commicie przygotowania wydania, a tag wskazuje następny commit,
  który dodaje tylko ten plik.
- K2: wektory RFC i porównanie Argon2id z `x/crypto` na 100 000 wejść (`docs/results/compare-2026-12-01.txt`).
- K3: `TestAttackCatalog` (13 scenariuszy) i skan OWASP ZAP 2.17.1 bez ostrzeżeń wysokich, średnich i niskich
  (`docs/results/zap-2026-12-10.txt`).
- K5: każdy z czterech fuzzerów ma 24 h rdzenia bez znalezisk na kodzie swojego pakietu takim jak w wydaniu
  (`docs/fuzzing.md`); `FuzzParseCookie` powtórzony 2026-12-11 na `a7c7b64`, bo `session` zmienił się w etapie 9.
- K6, K7: `TestSecretsNeverLeak`, `TestNoIOImports`, pomiary w `docs/results/bench-2026-12-10.txt`.
- K8: `cmd/demo` przechodzi test w przeglądarce (`tools/e2e`); odbioru w QMS jeszcze nie było.

Znane ograniczenia wersji podaje README (bez WebAuthn, bez „pieprzu”, okno TOTP ±1 okres, ADR 0003, 0007, 0010,
0011). Wpisy niżej to historia powstawania tej wersji.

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
- 2026-12-04: ADR 0005 (`sqlstore` dla PostgreSQL w bibliotece, testy zgodności magazynu).
- 2026-12-04: etap 3. Nowe pakiety publiczne `store`, `memstore`, `sqlstore`, `storetest`, `session` (wzorce
  w `api/`), dwanaście nowych kodów (`store-…`, `session-…`), moduł testów `tools/pgtest`. Klasa: format danych
  (tabele `goauthgo_accounts`, `goauthgo_sessions`, `goauthgo_schema`, wersja układu 1; ciasteczko
  `__Host-session` z tokenem 43 znaków Base64 URL) i zachowanie. Dotknięte wymagania: `SES-001`–`SES-006`,
  `SES-008`, `SES-009`, `ACC-007`, `STO-001`–`STO-004` (przyjęte).
- 2026-12-04: ADR 0006 (`htmx.min.js` pobierany, nie w repozytorium).
- 2026-12-04: etap 4. Nowe pakiety publiczne `csrf` i `httpauth` (wzorce w `api/`), nowe pole
  `session.Session.CSRFToken`, osiem nowych kodów (`csrf-…`, `httpauth-…`), `cmd/demo` z logowaniem i HTMX.
  Klasa: zachowanie. Dotknięte wymagania: `CSRF-001`, `CSRF-003`, `CSRF-004` (przyjęte).
- 2026-12-07: etap 5. Nowe pakiety publiczne `throttle` i `flow` (wzorce w `api/`), interfejs `store.Attempts`
  z typami `AttemptKey` i `AttemptCount` (rozszerza `store.Store`: własne implementacje magazynu muszą go dodać),
  jedenaście nowych kodów (`throttle-…`, `login-…`, `flow-…`). Klasa: format danych (migracja 2 `sqlstore`:
  tabela `goauthgo_attempts`) i zachowanie. Dotknięte wymagania: `THR-001`–`THR-005`, `PWD-015` (przyjęte).
- 2026-12-07: etap 6. Nowy pakiet publiczny `totp`; interfejs `store.Factors` z typami `TOTP` i `CodeHash`
  (rozszerza `store.Store`); w `flow` zmiana sygnatury `Login` (argument `Credentials` zamiast loginu i hasła),
  nowe operacje na drugim składniku i nowe pola konfiguracji; sześć nowych kodów. Klasa: format danych (migracja
  3 `sqlstore`: tabele `goauthgo_totp` i `goauthgo_backup_codes`; kod zapasowy 24 znaki Base32) i zachowanie.
  Dotknięte wymagania: `MFA-001`–`MFA-009`, `THR-006` (przyjęte).
- 2026-12-07: etap 7. Nowy pakiet publiczny `event` i `docs/events.md`; interfejs `store.Resets` z typem
  `ResetToken` (rozszerza `store.Store`); w `flow` operacje na kontach, hasłach i resecie, nowe pola konfiguracji,
  zmiana sygnatury `RemoveTOTP` (dodany argument `actor`), pięć nowych kodów; `session.Session.ID`,
  `session.Manager.Discard`, `throttle.Limiter.Count`. Klasa: format danych (migracja 4 `sqlstore`: tabela
  `goauthgo_reset_tokens`; token resetu 43 znaki Base64 URL) i zachowanie (logowanie konta oznaczonego do zmiany
  hasła jest odrzucane). Dotknięte wymagania: `EVT-001`–`EVT-005`, `ACC-001`–`ACC-006`, `RST-001`–`RST-006`,
  `PWD-009`, `PWD-010`, `SES-011` (przyjęte).
- 2026-12-08: etap 8. W `flow`: `Reauthenticate`, `ConfirmIdentity` z typami `Components` i `Confirmation`,
  `EndOtherSessions`, `SessionExpired`, pole konfiguracji `ReauthAttempts`, kod `reauth-session-ended`; w `session`:
  hak `Config.Expired`, `Manager.Revoke`, `NewContext`, `FromContext`; w `event` cztery kody (`reauth-succeeded`,
  `reauth-failed`, `sessions-ended`, `session-expired`); nowy osobny moduł `adapters/gosigngo`. Klasa: zachowanie
  (bez zmiany formatu danych i bez migracji). Dotknięte wymagania: `REA-001`–`REA-005`, `SES-012` (przyjęte),
  `EVT-004` (lista zdarzeń rozszerzona).
- 2026-12-09: ADR 0007 (domyślne okno kodu TOTP zostaje ±1 okres; odstępstwo od ASVS V6.5.5 zapisane). Klasa:
  dokumentacja.
- 2026-12-10: poprawka po fuzzingu w `totp`: `ParseURI` i `Key.URI` mają wspólne granice klucza (nowe stałe
  `MaxNameLength` = 255 bajtów, `MaxSecretLength` = 128 bajtów), a limit długości czytanego adresu rośnie z 2048
  do 4096 znaków, żeby każdy adres zapisany przez bibliotekę dawał się przeczytać. Klasa: zachowanie (`ParseURI`
  odrzuca nazwy i sekrety ponad granice, `Key.URI` zwraca dla nich pusty napis). Dotknięte wymagania: `MFA-002`,
  `SAFE-005`.
- 2026-12-10: etap 9, część pierwsza. `session`: `Config.MaxPerAccount`, `Config.RefuseOverLimit`, kod
  `session-limit`, `Manager.List`, `Manager.EndByID`. `flow`: `Sessions`, `EndSession`, `EnrollmentRequired`,
  `Config.RequireSecondFactor`, kody `login-session-limit` i `second-factor-enrollment-required`; metody `String`
  i `GoString` na `Credentials`, `Enrollment` i `ResetMessage` (stałe słowo zamiast sekretu); odmowa zmiany hasła
  z powodu złego bieżącego hasła albo opóźnienia zgłasza zdarzenie `reauth-failed` ze szczegółem
  `password-change`; zdarzenie `sessions-ended` ma szczegół `one` przy zakończeniu jednej sesji. Nowe:
  `internal/attack`, `tools/bench`, `tools/evidence`, `docs/attacks.md`, `docs/throttling.md`. Klasa: zachowanie
  (bez zmiany formatu danych i bez migracji). Dotknięte wymagania: `CSRF-002`, `PWD-012`, `PWD-013`, `SES-007`,
  `SES-010`, `SES-013`, `THR-007`, `MFA-010`, `SAFE-002`–`SAFE-006`, `SAFE-008`, `SAFE-009` (przyjęte); mapa norm
  przyjęta.
- 2026-12-10: etap 9, część druga. ADR 0008 (historia i wygasanie haseł wycofane z wersji 1; szkic `PWD-014` usunięty, ADR 0001 pkt 2 poprawiony)
  i ADR 0009 (`tools/zap`, `tools/e2e`). `cmd/demo` wysyła po HTTPS nagłówek `Strict-Transport-Security`
  (znalezisko skanu ZAP). Klasa: dokumentacja i narzędzia; kod biblioteki bez zmian.
- 2026-12-10: ADR 0001 potwierdzony przez właściciela; wiersz kampanii `FuzzParseOTPAuth` na `878de5a` (24 h rdzenia,
  bez znalezisk) w `docs/fuzzing.md`. Klasa: dokumentacja.
- 2026-12-11: ADR 0010 (wersja 1 bez „pieprzu”; odstępstwo od zalecenia NIST pkt 3.1.1.2 zapisane w mapie norm
  i w README). Klasa: dokumentacja.
- 2026-12-11: ADR 0011 (WebAuthn po wersji 1; nagłówki bezpieczeństwa ustawia aplikacja, nowy obowiązek `CR-020`).
  Klasa: dokumentacja.
