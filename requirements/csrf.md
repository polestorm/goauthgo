# Wymagania: CSRF

Status: przyjęte

Przyjęte w etapie 4 (2026-12-04) po przeglądzie z dokumentacją `net/http.CrossOriginProtection` (Go 1.26), ASVS
5.0.0 V3.5.1–V3.5.3 i NIST SP 800-63B-4 pkt 5.1 (brzmienie sprawdzone 2026-12-04); nagłówki HTMX według
dokumentacji htmx i sprawdzenia w przeglądarce z htmx 4.0.2.

| Id | Wymaganie |
|---|---|
| CSRF-001 | Każde żądanie metodą inną niż bezpieczna (GET, HEAD, OPTIONS), które pochodzi z innego pochodzenia, jest odrzucane kodem 403 na podstawie `Sec-Fetch-Site` i `Origin` (`net/http.CrossOriginProtection`), także gdy nie ma sesji (formularz logowania) i gdy niesie poprawny token. Zaufane pochodzenia podaje konfiguracja. |
| CSRF-003 | Token związany z sesją (HMAC-SHA-256 z tokenu sesji, więc zmienia się razem z nim, nie ujawnia go i nie wymaga zapisu w magazynie) jest domyślnie wymagany w każdym żądaniu metodą inną niż bezpieczna w ramach sesji. Jest przyjmowany z pola formularza `application/x-www-form-urlencoded` albo z nagłówka (HTMX, formularze wieloczęściowe), nigdy z adresu, i porównywany w czasie stałym. Treść formularza czytana w poszukiwaniu pola ma limit rozmiaru; przekroczenie daje błąd ze stałym kodem. Wywołujący może token wyłączyć (odstępstwo od NIST pkt 5.1, ADR 0003 pkt 2). |
| CSRF-004 | Żądanie HTMX z tej samej witryny przechodzi z tokenem w nagłówku. Bez ważnej sesji (także po jej wygaśnięciu) żądanie HTMX do strony dla zalogowanych dostaje 401 z nagłówkiem `HX-Redirect` na stronę logowania, zwykłe żądanie GET i HEAD przekierowanie 303, a pozostałe 401. |

Status: przyjęte

Przyjęte w etapie 9 (2026-12-10); kod jest od etapów 5–8, test `TestMethods` i scenariusz „cross-site request forgery” katalogu ataków.

| Id | Wymaganie |
|---|---|
| CSRF-002 | Operacje biblioteki zmieniające stan, które dostają żądanie HTTP (logowanie, wylogowanie, potwierdzenie generatora TOTP, wymuszona zmiana hasła, prośba o reset i reset, ponowne uwierzytelnienie), odmawiają stałym kodem `flow-method` żądaniom metodami GET, HEAD i OPTIONS. |
