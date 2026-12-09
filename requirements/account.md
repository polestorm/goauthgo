# Wymagania: konta

Status: przyjęte

Przyjęte w etapie 3 (2026-12-04), z magazynem.

| Id | Wymaganie |
|---|---|
| ACC-007 | Biblioteka nie tworzy żadnego konta sama: nowy magazyn (w pamięci i w bazie po migracji) jest pusty, bez kont domyślnych. |

Przyjęte w etapie 7 (2026-12-07) po przeglądzie z ADR 0015 QMS.Studio, Part 11 §11.300(a), (b) i ASVS V7.4.2.

| Id | Wymaganie |
|---|---|
| ACC-001 | Konto ma niezmienny identyfikator nadawany przy utworzeniu (domyślnie 128 losowych bitów), oddzielony od loginu; biblioteka i magazyn nie mają operacji, która go zmienia albo usuwa konto, więc identyfikator nie jest nadawany ponownie. Nowe konto nie ma hasła: pierwsze ustawia właściciel tokenem resetu. |
| ACC-002 | Login jest normalizowany funkcją podaną przez aplikację (ADR 0004 pkt 1) przed zapisem przy tworzeniu konta i zmianie loginu oraz przed wyszukaniem konta i liczeniem prób przy logowaniu i resecie; bez funkcji jest używany tak, jak go podano. Dwa konta, także zamknięte, nie mają tego samego loginu po normalizacji. |
| ACC-003 | Konto jest w jednym z trzech stanów: aktywne, zablokowane przez administratora, zamknięte. Zalogować się i zresetować hasło może tylko konto aktywne, a odmowa nie zdradza stanu. Opóźnienia i blokada po nieudanych próbach należą do ograniczania prób (`THR`), nie do stanu konta. Konta się nie usuwa. |
| ACC-004 | Zmiana loginu nie zmienia identyfikatora konta ani niczego, co się do niego odwołuje; wymaga niedawnego uwierzytelnienia i zgłasza zdarzenie ze starym i nowym loginem, z powiadomieniem na oba. |
| ACC-005 | Login konta zamkniętego pozostaje zajęty. Przekazanie go innemu kontu jest osobną, jawną operacją administratora, dozwoloną tylko dla konta zamkniętego, która zgłasza zdarzenie z oboma identyfikatorami kont. |
| ACC-006 | Zablokowanie i zamknięcie konta kończą wszystkie jego sesje i usuwają jego tokeny resetu. |
