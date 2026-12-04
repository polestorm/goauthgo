# ADR 0006: `htmx.min.js` dla aplikacji demonstracyjnej jest pobierany, nie trzymany w repozytorium

Stan: **przyjęte przez właściciela 2026-12-04** (odpowiedź na pytanie 11 z `open-questions.md`).

## Decyzja

Plik `htmx.min.js` (licencja 0BSD), którego `cmd/demo` i testy HTMX potrzebują od etapu 4, pobiera `tools/fetch`
do `testdata/fetched/` z adresu i z sumą SHA-256 zapisanymi w `testdata/sources.json`. Aplikacja demonstracyjna
dostaje jego ścieżkę parametrem i działa potem bez sieci. Cudzego kodu nie trzymamy w repozytorium.

## Skutki

- Bez pobranego pliku `cmd/demo` startuje bez części HTMX i mówi o tym wprost; testy, które go potrzebują, kończą
  się błędem z poleceniem pobrania, a nie pominięciem.
- Biblioteka nie zawiera HTMX i nie zależy od jego wersji: obsługuje nagłówki żądań HTMX opisane w jego
  dokumentacji.
