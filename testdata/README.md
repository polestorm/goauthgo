# Dane testowe

| Katalog | Zawartość | Źródło | Licencja | W repozytorium |
|---|---|---|---|---|
| `sources.json` | manifest danych pobieranych: adres, suma SHA-256 | pisany ręcznie, sumy dopisuje `tools/fetch -record` | jak repozytorium | tak |
| `fetched/rfc/` | teksty RFC 9106, RFC 7693, RFC 4226, RFC 6238 | `rfc-editor.org`, przez `tools/fetch` | IETF Trust Legal Provisions | nie |
| `fetched/asvs/` | wykaz wymagań OWASP ASVS 5.0.0 (CSV) | `github.com/OWASP/ASVS`, commit tagu `v5.0.0_release`, przez `tools/fetch` | CC BY-SA 4.0 | nie |
| `fetched/phc/` | specyfikacja formatu napisów PHC (`phc-strings.md`) | `github.com/C2SP/C2SP`, przypięty commit, przez `tools/fetch` | według C2SP (nie kopiujemy do repozytorium) | nie |
| `fetched/passwords/` | 100 000 najczęstszych haseł ze zbioru „ten million passwords” (Mark Burnett, 2015) | `github.com/danielmiessler/SecLists`, przypięty commit, przez `tools/fetch` | MIT (SecLists) | nie; pochodny plik `password/common.txt` tak (`tools/pwlist`, wpis w `NOTICE`) |
| `fetched/htmx/` | `htmx.min.js` 4.0.2 dla `cmd/demo` (ADR 0006) | `github.com/bigskysoftware/htmx`, commit tagu `v4.0.2`, przez `tools/fetch` | 0BSD | nie |
| `password/testdata/gopasshashgo.txt` | 48 haszy w formacie `gopasshashgo` dla haseł wyliczanych w teście | `tools/compare -corpus 48` (`x/crypto/argon2` jako czarna skrzynka) | jak repozytorium | tak |
| `<pakiet>/testdata/fuzz/` | wejścia regresji fuzzingu, od etapu 1 | znaleziska kampanii | jak repozytorium | tak |

```sh
go -C tools/fetch run . -root ../..            # pobiera wszystko, czego brakuje, i sprawdza sumy
go -C tools/fetch run . -root ../.. -verify    # tylko sprawdza to, co już pobrane
```

## Wektory testowe

Wektory bierzemy z tekstu specyfikacji, nie z cudzych repozytoriów: testy wycinają je z pobranych plików RFC
(RFC 9106 pkt 5; RFC 7693 dodatki A i E; RFC 4226 dodatek D; RFC 6238 dodatek B; przykład ze specyfikacji PHC), więc wektor nie jest przepisany
ręcznie i nie pochodzi z cudzej implementacji (`docs/provenance.md`). Test, który potrzebuje pobranego pliku, a go
nie znajduje, kończy się błędem z poleceniem pobrania, a nie pominięciem: brak danych nie może wyglądać jak zgodność.

## Wykaz ASVS

`TestStandardsCoverage` czyta z wykazu identyfikatory i poziomy wymagań, żeby lista punktów kryterium K1 nie była
przepisana ręcznie. Treści wymagań nie kopiujemy do repozytorium: `requirements/standards.md` podaje nasz skrót po
polsku.

## Czego jeszcze nie ma

- teksty NIST SP 800-63B-4, Part 11 i Aneksu 11 nie są danymi testowymi i nie są pobierane:
  `requirements/standards.md` podaje wersję, adres i datę, pod którą sprawdzono brzmienie.
