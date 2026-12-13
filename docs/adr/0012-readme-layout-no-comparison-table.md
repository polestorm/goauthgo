# ADR 0012: README w układzie rodziny, bez tabeli porównania z konkurencją; dziennik testów wydań

Stan: **przyjęte przez właściciela 2026-12-13** (zgoda na commit przebudowanego README i `docs/test-log.md`;
reguła rodziny z 2026-12-07 o projektach bez mierzonego porównania).

## Decyzja

1. `README.md` ma stały układ rodziny go*go: opis, „Why goauthgo” (z listą słabości), „Contents”, „Usage”,
   „Status”, „The test corpus”, „How the comparison was measured”, „Documentation”, „License”.
2. README **nie ma tabeli porównania z konkurencją** i mówi to wprost. Nie powstają dla niej narzędzia, korpus
   porównawczy ani `docs/methodology.md`.
3. `docs/test-log.md` (po angielsku, bo odsyła do niego README) to dziennik testów wydań: dla każdej wersji
   kampanie fuzzingu na jej kodzie oraz przebiegi korpusów i sprawdzeń. Wpisy się dopisuje, nie poprawia.
   `docs/fuzzing.md` zostaje dziennikiem pojedynczych przebiegów i znalezisk.

## Powody

- Biblioteki uwierzytelniania nie da się uczciwie zmierzyć z innymi jedną liczbą: różnią się zakresem (sesje,
  CSRF, drugi składnik, reset), a czas i rozmiar nie są tu miarą jakości. Porównanie zgodności z normami
  wymagałoby oceny cudzych bibliotek, której nie umiemy zrobić powtarzalnie.
- Zasada czystego rodowodu zabrania czytać kod tych bibliotek; wolno je tylko uruchamiać jako czarną skrzynkę.
- Jedyne mierzone porównanie, własny Argon2id względem `golang.org/x/crypto/argon2` (K2), zostaje: ma narzędzie
  w repozytorium (`tools/compare`), surowy wynik w `docs/results/` i opis w `docs/testing.md`; README podaje je
  w sekcji „How the comparison was measured” razem z wynikiem niekorzystnym dla nas (7–21 % wolniej).

## Skutki

- Odstępstwo od układu rodziny (brak tabeli z medalami, brak `docs/methodology.md`) jest zapisane w
  `.claude/CLAUDE.md` projektu.
- Gdy pojawi się porównanie dające się powtórzyć z zewnątrz, wraca według reguł rodziny o porównaniach.
- Każde wydanie dopisuje sekcję do `docs/test-log.md`; sekcja „Status” README podaje czas fuzzingu wydanego kodu
  z odsyłaczem do dziennika.
