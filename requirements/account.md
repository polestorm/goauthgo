# Wymagania: konta

Status: przyjęte

Przyjęte w etapie 3 (2026-12-04), z magazynem.

| Id | Wymaganie |
|---|---|
| ACC-007 | Biblioteka nie tworzy żadnego konta sama: nowy magazyn (w pamięci i w bazie po migracji) jest pusty, bez kont domyślnych. |

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z ADR 0015 QMS.Studio i tekstem norm na początku etapu 3 (magazyn) i 7.

| Id | Wymaganie |
|---|---|
| ACC-001 | Konto ma niezmienny identyfikator nadawany przy utworzeniu, oddzielony od identyfikatora logowania; identyfikator konta nigdy nie jest nadawany ponownie. |
| ACC-002 | Identyfikator logowania (adres e-mail) jest normalizowany przed porównaniem i zapisem: część domenowa małymi literami, postać NFC; część lokalna bez zmian (opcja: bez rozróżniania wielkości liter). Dwa aktywne konta nie mają tego samego identyfikatora po normalizacji. |
| ACC-003 | Konto jest w jednym ze stanów: aktywne, zablokowane czasowo, zablokowane przez administratora, dezaktywowane. Zalogować się może tylko konto aktywne. Konta się nie usuwa: biblioteka nie ma operacji usunięcia. |
| ACC-004 | Zmiana adresu e-mail nie zmienia identyfikatora konta ani jego historii; wymaga świeżego ponownego uwierzytelnienia i emituje zdarzenie ze starym i nowym adresem. |
| ACC-005 | Adres dezaktywowanego konta pozostaje zajęty. Przypisanie go innemu kontu jest osobną, jawną operacją administratora, która emituje zdarzenie z oboma identyfikatorami kont. |
| ACC-006 | Dezaktywacja i blokada konta kończą wszystkie jego sesje i unieważniają tokeny resetu. |
