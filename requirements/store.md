# Wymagania: magazyn

Status: przyjęte

Przyjęte w etapie 3 (2026-12-04); decyzja: ADR 0005.

| Id | Wymaganie |
|---|---|
| STO-001 | Kontrakt magazynu (`store`): każda operacja jest atomowa także przy równoczesnych wywołaniach (jeden identyfikator logowania dostaje jedno konto, jedna sesja jedną zamianę tokenu, jeden stan licznika prób jedną zmianę, jeden okres TOTP, jeden kod zapasowy i jeden token resetu jedno użycie), każdy błąd ma stały kod, czas zachowuje dokładność mikrosekundy, kont się nie usuwa, a identyfikator logowania konta zamkniętego pozostaje zajęty. Kontrakt sprawdza zestaw `storetest`; przechodzą go `memstore` oraz `sqlstore` na PostgreSQL 16, 17 i 18 ze sterownikami pgx i lib/pq (`tools/pgtest`). |
| STO-002 | `sqlstore.Migrate` tworzy tabele w pustej bazie i uzupełnia brakujące wersje układu w jednej transakcji; powtórzone niczego nie zmienia, wywołane równocześnie z wielu instancji daje jeden układ, a bazy z nowszym układem niż znany nie rusza i zwraca błąd. |
| STO-003 | Tabele `sqlstore` nie mają kolumny na sekret w postaci jawnej: sesja jest zapisana pod skrótem tokenu (32 bajty), hasło jako napis PHC, kod zapasowy i token resetu jako skróty (32 bajty). Wyjątkiem z natury rzeczy jest sekret TOTP, który trzeba odtworzyć przy każdym sprawdzeniu kodu: kolumna przechowuje to, co przekazała biblioteka, czyli sekret zaszyfrowany funkcją aplikacji, jeśli ją podano (`MFA-008`). Test porównuje listę kolumn z zapisaną, więc zmiana układu wymaga świadomej zmiany testu i nowej migracji. |
| STO-004 | Awaria bazy wraca jako błąd z kodem `store-failure` i przyczyną do odczytania przez `errors.Is`/`errors.As`; sesja przy awarii magazynu nie jest uznawana za ważną (`session-store-failure`). |
