# Wymagania: zdarzenia

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z Part 11 §11.300(d) i Aneksem 11 pkt 12 na początku etapu 7.

| Id | Wymaganie |
|---|---|
| EVT-001 | Każde zdarzenie bezpieczeństwa ma stały kod, czas, identyfikator konta (jeśli znany), odniesienie do sesji (nie token) i adres sieciowy; wszystkie kody są w `docs/events.md`. |
| EVT-002 | Zdarzenie trafia do haka wywołującego, zanim operacja zwróci wynik; gdy hak zwraca błąd przy operacji udanej, operacja kończy się błędem (nie ma logowania bez zdarzenia). |
| EVT-003 | Zdarzenie nie zawiera hasła, kodu, tokenu ani sekretu TOTP. |
| EVT-004 | Zdarzenia obejmują: logowanie udane i nieudane, blokadę i odblokowanie, wylogowanie, wygaśnięcie sesji, zmianę hasła, włączenie, wyłączenie i usunięcie TOTP, wydanie i użycie kodu zapasowego, prośbę o reset i reset, ponowne uwierzytelnienie udane i nieudane, zmianę adresu, dezaktywację, ponowne przypisanie adresu. |
| EVT-005 | Zdarzenia zmieniające dane uwierzytelniania (hasło, TOTP, adres, reset) mają znacznik „powiadom właściciela konta” i adresy, na które wywołujący ma wysłać powiadomienie (przy zmianie adresu: stary i nowy). |
