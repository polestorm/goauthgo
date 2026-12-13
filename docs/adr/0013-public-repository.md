# ADR 0013: repozytorium publiczne

Stan: **przyjęte przez właściciela 2026-12-13** („jeżeli jest już gotowe do być publicznym, to upublicznij je”).

## Decyzja

Repozytorium `github.com/polestorm/goauthgo` jest publiczne od 2026-12-13, w wersji `v0.1.0`, przed odbiorem
u pierwszego odbiorcy. Odbiór (część K8) i `v1.0.0` zostają odłożone, aż odbiorca zacznie powstawać.

## Co sprawdzono przed zmianą widoczności

- **Historia** (20 commitów, wszystkie gałęzie): bez kluczy prywatnych, tokenów, adresów wewnętrznych, nazw
  maszyn w sieci lokalnej i ścieżek katalogu domowego (przeszukanie `git log -p --all` wzorcami; to samo dla
  drzewa pilnuje test `TestNoPrivatePaths`).
- **Dane testowe:** hasła i konta w testach są stałymi testowymi albo wyliczane; hasze w
  `password/testdata/gopasshashgo.txt` powstały z haseł wyliczanych funkcją testową (`docs/provenance.md`).
- **Autor commitów** taki sam jak w pozostałych publicznych repozytoriach rodziny.
- **Licencje:** `LICENSE` (Apache 2.0) i `NOTICE` z listą haseł SecLists (MIT); dane cudzych autorów są pobierane,
  nie zacommitowane.
- **Zależności:** moduł główny nie ma żadnych; adapter wymaga publicznego `gosigngo v0.1.0`.
- **Tagi** `v0.1.0` i `adapters/gosigngo/v0.1.0` są podpisane; po upublicznieniu zapisuje je publiczna baza sum,
  więc tym bardziej ich nie przesuwamy.

## Czego nie sprawdzono

CI na GitHubie nie przeszło przed zmianą widoczności ani razu: w repozytorium prywatnym każdy przebieg kończył
się po kilku sekundach z powodu rozliczeń konta, nie kodu. Pierwszy prawdziwy przebieg (także zadania `browser`
i kroku adaptera) następuje po upublicznieniu; jego wynik zapisuje `docs/CHANGELOG.md`.

## Skutki

- Przy upublicznieniu: temat `gogo` na GitHubie i wpis w tabeli projektów `polestorm/README.md`.
- README mówi wprost, że to pierwsze wydanie do wypróbowania i że API może się zmienić przed 1.0.
- `.claude/CLAUDE.md` i dokumenty projektowe wymieniają pierwszego odbiorcę z nazwy, tak jak w `gosigngo`.
