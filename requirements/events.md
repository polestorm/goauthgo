# Wymagania: zdarzenia

Status: przyjęte

Przyjęte w etapie 7 (2026-12-07) po przeglądzie z Part 11 §11.300(d) i Aneksem 11 pkt 12.

| Id | Wymaganie |
|---|---|
| EVT-001 | Każde zdarzenie bezpieczeństwa ma stały kod, czas z zegara biblioteki, identyfikator konta (jeśli znany), odniesienie do sesji (wyprowadzone ze skrótu tokenu, nie token) i adres klienta; operacje administratora podają, kto je wykonał. Wszystkie kody są w `docs/events.md`, a test pilnuje zgodności tabeli z kodem. |
| EVT-002 | Zdarzenie trafia do funkcji aplikacji, zanim operacja zwróci wynik; gdy funkcja zwraca błąd, operacja kończy się błędem, a sesja zaczęta przez udane logowanie jest wycofywana (nie ma logowania bez zdarzenia). |
| EVT-003 | Zdarzenie nie zawiera hasła, kodu jednorazowego ani zapasowego, tokenu sesji, tokenu CSRF, tokenu resetu ani sekretu TOTP. |
| EVT-004 | Zdarzenia obejmują: logowanie udane i nieudane (z kodem przyczyny, także opóźnienie i blokadę), wylogowanie, zmianę hasła, włączenie, wyłączenie i usunięcie TOTP, wydanie i użycie kodu zapasowego, prośbę o reset, wydanie tokenu przez administratora, reset udany i nieudany, utworzenie konta, zmianę stanu konta, odblokowanie składnika, zmianę loginu i przekazanie loginu. Od etapu 8 także: ponowne uwierzytelnienie udane i nieudane, zakończenie pozostałych sesji i wygaśnięcie sesji (to ostatnie zgłasza zarządca sesji przez `session.Config.Expired`). |
| EVT-005 | Zdarzenia zmieniające dane uwierzytelniania (hasło, TOTP, kody zapasowe, login, reset, stan konta) mają znacznik „powiadom właściciela konta” i loginy, na które aplikacja ma wysłać powiadomienie (przy zmianie i przekazaniu loginu: stary i nowy). |
