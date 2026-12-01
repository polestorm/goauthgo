# Wymagania: odzyskiwanie

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z NIST SP 800-63B-4 pkt 4.2 i ASVS V6.4 na początku etapu 7.

| Id | Wymaganie |
|---|---|
| RST-001 | Token resetu ma 256 losowych bitów z `crypto/rand`, jest związany z jednym kontem i jedną prośbą, działa jeden raz i wygasa (domyślnie po 30 min, najwyżej po 24 h); magazyn dostaje wyłącznie jego skrót. |
| RST-002 | Token jest przekazywany wywołującemu do wysyłki przez jego interfejs poczty; biblioteka sama niczego nie wysyła. |
| RST-003 | Reset hasła nie omija drugiego składnika: konto z włączonym TOTP musi przy resecie podać kod TOTP albo kod zapasowy. |
| RST-004 | Udany reset kończy wszystkie sesje konta, unieważnia pozostałe tokeny resetu i emituje zdarzenie oznaczone do powiadomienia właściciela konta. |
| RST-005 | Reset przez administratora: administrator uruchamia reset, ale nie wybiera i nie poznaje trwałego hasła. Hasło tymczasowe jest losowe, działa jeden raz, wygasa i przy pierwszym logowaniu wymusza zmianę. |
| RST-006 | Prośby o reset i próby użycia tokenu podlegają ograniczaniu prób. |
