# Wymagania: odzyskiwanie

Status: przyjęte

Przyjęte w etapie 7 (2026-12-07) po przeglądzie z ASVS 5.0.0 V6.4 i ADR 0015 QMS.Studio.

| Id | Wymaganie |
|---|---|
| RST-001 | Token resetu ma 256 losowych bitów z `crypto/rand`, jest związany z jednym kontem, działa jeden raz (także przy równoczesnych żądaniach) i wygasa (domyślnie po 30 min, najwyżej po 24 h); magazyn dostaje wyłącznie jego skrót. Odrzucone hasło albo kod nie zużywają tokenu. |
| RST-002 | Token jest przekazywany funkcji aplikacji do wysyłki; biblioteka sama niczego nie wysyła. Odpowiedź na prośbę o reset jest taka sama dla loginu z kontem aktywnym, nieaktywnym i bez konta; wiadomość dostaje tylko konto aktywne. |
| RST-003 | Reset hasła nie omija drugiego składnika: konto z potwierdzonym generatorem musi przy resecie podać kod jednorazowy albo zapasowy. |
| RST-004 | Udany reset kończy wszystkie sesje konta, usuwa pozostałe tokeny resetu, zdejmuje blokadę hasła i zgłasza zdarzenie z powiadomieniem właściciela. |
| RST-005 | Reset przez administratora (także pierwsze hasło nowego konta): administrator wydaje jednorazowy, wygasający token do przekazania właścicielowi; nie wybiera i nie poznaje hasła. Zastępuje to hasło tymczasowe ze szkicu: właściciel ustawia własne hasło tokenem, więc nie ma hasła znanego dwóm osobom. Zdarzenie podaje, kto wydał token. |
| RST-006 | Prośby o reset są ograniczane na login i na adres klienta, użycia tokenu na adres: po darmowych próbach rośnie czekanie, nic nie jest blokowane, licznik wygasa. Limit dla loginu działa tak samo dla loginu bez konta. |
