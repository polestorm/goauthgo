# Wymagania: bezpieczeństwo

Status: przyjęte

Reguła procesu, przyjęta w etapie 0 (2026-11-30).

| Id | Wymaganie |
|---|---|
| SAFE-007 | Dane prywatne nie trafiają do repozytorium: żaden plik nie zawiera ścieżki katalogu domowego (śladu maszyny, na której powstał); konta, hasła i sekrety testowe powstają w testach, a nie leżą w plikach. |

Przyjęte w etapie 1 (2026-12-01), z pierwszym kodem biblioteki: `TestNoIOImports`.

| Id | Wymaganie |
|---|---|
| SAFE-001 | Pakiety biblioteki (wszystko poza `cmd/`, `tools/` i plikami testów) importują tylko pakiety z listy dozwolonych w `internal/project/api_test.go` i własne pakiety modułu; nie importują `os`, `net`, `os/exec`, `syscall`, `unsafe`, `plugin`, `log` ani `fmt`. `net/http` wolno importować tylko pakietom, które obsługują żądania (`httpauth`, `csrf`, `session`), i tylko po to. Biblioteka nie otwiera połączeń ani plików. |

Status: przyjęte

Przyjęte w etapie 9 (2026-12-10).

| Id | Wymaganie |
|---|---|
| SAFE-002 | Hasła, kody, tokeny i sekrety TOTP nie trafiają do błędów ani zdarzeń: test przechodzi przez wszystkie operacje dotykające sekretów, przechwytuje każdy zwrócony błąd i każde zdarzenie i szuka w nich sekretów użytych w scenariuszu. Typy niosące sekret (`flow.Credentials`, `flow.Enrollment`, `flow.ResetMessage`) wypisane przez pakiet `fmt` dają stałe słowo. Biblioteka niczego nie loguje. |
| SAFE-003 | Wartość tajną z wejścia (skrót hasła, token CSRF, kod jednorazowy) biblioteka porównuje w czasie stałym (`crypto/subtle`). Tokenów sesji i resetu oraz kodów zapasowych nie porównuje: magazyn wyszukuje ich skrót SHA-256. Test pilnuje, żeby w kodzie biblioteki nie było porównania bajtów w czasie zależnym od treści. |
| SAFE-004 | Magazyn dostaje wyłącznie skróty tokenów sesji i resetu oraz kodów zapasowych; nie dostaje haseł ani kodów jednorazowych. Test czyta cały stan magazynu po scenariuszu i nie znajduje w nim żadnego z nich. Sekret generatora TOTP magazyn przechowuje; aplikacja może go szyfrować (`Seal`, `Open`). |
| SAFE-005 | Żadna funkcja publiczna nie panikuje dla żadnego wejścia; parsery (ciasteczka, napisy PHC, adresy `otpauth`, formularze) mają limity rozmiaru o bezpiecznych wartościach domyślnych (`FuzzParse*`). |
| SAFE-006 | Czas pochodzi z zegara podanego w konfiguracji; kod biblioteki nie woła zegara systemowego, a `time.Now` występuje tylko jako wartość domyślna pola konfiguracji. |
| SAFE-008 | Wszystkie wartości losowe (sól, tokeny, sekrety, kody) pochodzą z `crypto/rand`; `math/rand` nie jest na liście dozwolonych importów biblioteki. |
| SAFE-009 | Katalog ataków kryterium K3 (`docs/attacks.md`) jest testem: każdy scenariusz atakuje przez HTTP aplikację złożoną z pakietów biblioteki i sprawdza, co zatrzymało napastnika (`TestAttackCatalog`). |
