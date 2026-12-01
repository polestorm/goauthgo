# Wymagania: sesje

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z RFC 6265 i 6265bis, NIST SP 800-63B-4 pkt 5 i ASVS V3.3 i V7 na początku
etapu 3.

| Id | Wymaganie |
|---|---|
| SES-001 | Token sesji ma 256 losowych bitów z `crypto/rand` i powstaje dla każdej sesji od nowa; magazyn dostaje wyłącznie jego skrót SHA-256. |
| SES-002 | Ciasteczko sesji ma nazwę z przedrostkiem `__Host-`, atrybuty `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax` (opcja `Strict`), nie ma atrybutu `Domain` i zawiera tylko nieprzezroczysty token. Token trafia do klienta wyłącznie w nagłówku `Set-Cookie`. |
| SES-003 | Sesja ma limit bezczynności (parametr konfiguracji) egzekwowany po stronie serwera; aktywność przesuwa go, a po jego upływie sesja jest zakończona. |
| SES-004 | Sesja ma limit bezwzględny liczony od uwierzytelnienia; po jego upływie jest zakończona niezależnie od aktywności. |
| SES-005 | Sesja powstaje wyłącznie w wyniku udanego uwierzytelnienia. Po zalogowaniu, ponownym uwierzytelnieniu i zmianie uprawnień klient dostaje nowy token, a poprzedni przestaje działać (ochrona przed utrwaleniem sesji). |
| SES-006 | Wylogowanie unieważnia sesję w magazynie i każe przeglądarce usunąć ciasteczko; token przechwycony przed wylogowaniem nie daje dostępu. |
| SES-007 | Konto może wylistować swoje aktywne sesje (czas utworzenia, ostatnia aktywność, adres) oraz zakończyć wybraną, wszystkie albo wszystkie poza bieżącą. |
| SES-008 | Administrator może zakończyć sesje wskazanego konta albo wszystkie sesje. |
| SES-009 | Sesja zapisuje sposób uwierzytelnienia (np. `password`, `password+totp`) i jego czas; sposób zapisany w sesji nigdy nie jest silniejszy niż faktycznie sprawdzony. |
| SES-010 | Limit równoległych sesji konta jest opcją; po jego osiągnięciu kończona jest najstarsza sesja albo logowanie jest odrzucane (wybór w konfiguracji). |
| SES-011 | Po zmianie hasła i po zmianie ustawień TOTP wywołujący może jednym wywołaniem zakończyć wszystkie pozostałe sesje konta; po resecie hasła kończone są wszystkie. |
| SES-012 | Każde żądanie weryfikuje token w magazynie po stronie serwera; sesja wygasła, zakończona albo należąca do konta nieaktywnego jest odrzucana, a wygaśnięcie emituje zdarzenie. |
| SES-013 | Obsługa żądania z ważną sesją, bez czasu magazynu, trwa poniżej 50 µs (`tools/bench`). |
