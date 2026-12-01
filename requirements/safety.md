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

Status: szkic

Szkic z etapu 0 (2026-11-30); każde wymaganie przyjmuje etap, który dodaje pierwszy kod, którego dotyczy.

| Id | Wymaganie |
|---|---|
| SAFE-002 | Hasła, kody, tokeny i sekrety TOTP nie trafiają do logów, błędów ani zdarzeń: typ przenoszący sekret nie ma metody, która go wypisuje, a test przechwytuje wszystko, co biblioteka przekazuje hakom i zwraca w błędach, i szuka w tym sekretów użytych w scenariuszu. |
| SAFE-003 | Porównania skrótów haseł, tokenów i kodów są w czasie stałym (`crypto/subtle`). |
| SAFE-004 | Magazyn dostaje wyłącznie skróty tokenów sesji i resetu oraz kodów zapasowych; test czyta cały stan magazynu po scenariuszu i nie znajduje w nim żadnego tokenu ani kodu. |
| SAFE-005 | Żadna funkcja publiczna nie panikuje dla żadnego wejścia; parsery (ciasteczka, napisy PHC, adresy `otpauth`, formularze) mają limity rozmiaru o bezpiecznych wartościach domyślnych (`FuzzParse*`). |
| SAFE-006 | Czas pochodzi z interfejsu zegara podanego przez wywołującego; biblioteka nie czyta zegara systemowego poza domyślną implementacją tego interfejsu. |
| SAFE-008 | Wszystkie wartości losowe (sól, tokeny, sekrety, kody) pochodzą z `crypto/rand`; `math/rand` nie jest importowany przez bibliotekę. |
