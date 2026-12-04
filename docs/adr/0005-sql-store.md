# ADR 0005: magazyn SQL dla PostgreSQL w bibliotece

Stan: **przyjęte przez właściciela 2026-12-04** (odpowiedź na pytanie 2 z `open-questions.md`, wariant B).

## Kontekst

Biblioteka nie dotyka sieci ani dysku; konta, sesje, tokeny jednorazowe i liczniki prób zapisuje przez interfejsy
podane przez aplikację. Bez gotowej implementacji każda aplikacja pisze zapis do bazy sama, razem z miejscami,
w których łatwo o błąd bezpieczeństwa (token zużywany dokładnie raz, liczniki przy równoczesnych żądaniach).

## Decyzja

1. Biblioteka dostarcza pakiet `sqlstore`: implementację interfejsów magazynu na `database/sql` dla PostgreSQL,
   ze skryptami tworzącymi tabele. Sterownik i otwarte połączenie podaje aplikacja, więc moduł nadal nie ma
   zależności, a biblioteka sama nie otwiera połączeń. `database/sql` wolno importować tylko temu pakietowi.
2. Wspólny zestaw testów zgodności `storetest` przechodzi każda implementacja: `memstore` (pamięć, do testów
   i demo), `sqlstore` i własna implementacja aplikacji, która woli swoje tabele.
3. `sqlstore` jest testowany na prawdziwym PostgreSQL 16, 17 i 18 w osobnym module `tools/pgtest` (sterownik jest
   zależnością tego modułu, nie biblioteki).
4. Tabele mają przedrostek `goauthgo_` i numerowane migracje. Układ tabel jest formatem danych: zmiana wymaga
   nowej migracji i wpisu w `docs/CHANGELOG.md`.

## Skutki

- Każdy etap, który dodaje dane do magazynu (liczniki prób, TOTP, tokeny resetu), dodaje interfejs, przypadki
  w `storetest`, implementację w obu magazynach i migrację.
- Inne bazy niż PostgreSQL nie są obsługiwane; aplikacja na innej bazie pisze własną implementację i sprawdza ją
  zestawem `storetest`.
