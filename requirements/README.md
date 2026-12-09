# Wymagania

Każde wymaganie ma identyfikator `PREFIKS-nnn`. Testy odwołują się do nich przez `REQ: PREFIKS-nnn`; test
`TestRequirementsCovered` sprawdza pokrycie w obie strony.

| Prefiks | Plik | Zakres | Etap | Status |
|---|---|---|---|---|
| `STD` | `standards.md` | mapa ASVS 5.0.0, NIST SP 800-63B-4, Part 11 §11.300, Aneks 11 pkt 12 → wymagania albo obowiązki wywołującego (`CR-nnn` w `docs/caller-responsibilities.md`) | 0 | szkic |
| `API` | `api.md` | pokrycie wymagań i norm, brak zależności, wzorzec API, kody błędów, dokumentacja | 0, 1 | przyjęte |
| `ACC` | `account.md` | konta, identyfikatory, stany, ponowne przypisanie | 3, 7 | przyjęte |
| `PWD` | `password.md` | Argon2id, PHC, polityka, migracja | 1, 2, 3, 9 | PWD-001–011 i PWD-015 przyjęte, reszta szkic |
| `SES` | `session.md` | sesje, ciasteczka, limity czasu | 3, 7, 8, 9 | SES-001–006, SES-008, SES-009, SES-011, SES-012 przyjęte, reszta szkic |
| `STO` | `store.md` | kontrakt magazynu, `sqlstore`, migracje | 3 | przyjęte |
| `CSRF` | `csrf.md` | ochrona przed CSRF, HTMX | 4 | CSRF-001, CSRF-003, CSRF-004 przyjęte, CSRF-002 szkic |
| `THR` | `throttle.md` | ograniczanie prób, blokady, wyliczanie kont | 5 | THR-001–006 przyjęte, THR-007 szkic |
| `MFA` | `totp.md` | TOTP, kody zapasowe | 6, 7 | MFA-001–009 przyjęte, MFA-010 szkic |
| `RST` | `reset.md` | odzyskiwanie i reset przez administratora | 7 | przyjęte |
| `REA` | `reauth.md` | ponowne uwierzytelnienie | 8 | przyjęte |
| `EVT` | `events.md` | kody zdarzeń | 7, 8 | przyjęte |
| `SAFE` | `safety.md` | sekrety, czas stały, brak wejścia-wyjścia, dane prywatne | 0–9 | SAFE-001 i SAFE-007 przyjęte, reszta szkic |

## Szkic a wymaganie przyjęte

Plik ma wiersz `Status: szkic` albo `Status: przyjęte` (dokładnie te słowa, nic więcej w wierszu); wiersz dotyczy
tabel pod nim, do następnego takiego wiersza, więc jeden plik może mieć tabelę przyjętą i tabelę szkiców. Szkice
zapisano w etapie 0 (2026-11-30), żeby sesja produkcyjna znała zamiar; etap zaczyna się od przeglądu swoich szkiców
**z tekstem specyfikacji i normy w ręku**, poprawienia ich i zmiany statusu. `TestRequirementsCovered` wymaga testu
tylko dla wymagań przyjętych, ale odwołanie `REQ:` do nieistniejącego identyfikatora jest błędem zawsze.
Identyfikator raz przyjęty nie zmienia znaczenia; wymaganie wycofane zostaje w pliku z dopiskiem.

## Normy

`standards.md` nie jest sprawdzany przez `TestRequirementsCovered`, tylko przez `TestStandardsCoverage` (K1): punkt
normy nie ma własnego testu, ma wiersz wskazujący wymagania, które go realizują, albo obowiązek wywołującego. Listę
punktów ASVS test bierze z pobranego wykazu (`testdata/fetched/asvs/`), pozostałe listy są w teście. Gdy plik
dostanie `Status: przyjęte`, każde wskazane wymaganie musi być przyjęte, czyli mieć test.
