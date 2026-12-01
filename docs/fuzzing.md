# Dziennik fuzzingu

Kryterium K5 (ADR 0001): fuzzery `FuzzParse*` bez paniki i bez naruszenia niezmienników przez co najmniej 24 h
łącznie na kandydacie do wydania. Kampanię prowadzi `tools/fuzz` (przeniesione z `gosigngo` w etapie 0); każdy
przebieg dopisuje tu jeden wiersz. Stan z 2026-12-01: jest `FuzzParsePHC` (etap 1); pierwszą kampanię (25 h, 6 procesów)
zlecono 2026-12-01 na stację M6 z paczki commita `aa44f34` (kolejka; start po bieżącym zadaniu stacji); wiersz dopisze `-import` po jej końcu. Lokalny przebieg sprawdzający (60 s, `-parallel 2`, binarka
z `-fuzz=Fuzz`, 7,3 mln wykonań) nie dał znalezisk; nie liczy się do K5.

## Gdzie wolno uruchamiać

Kolejność według reguł rodziny (`~/.claude/CLAUDE.md`, „Fuzzing i inne długie obciążenia procesora”):

1. **Mac mini „M5 Pro”** (darwin/arm64, 15 rdzeni): wybór domyślny; `-test.parallel` najwyżej 10.
2. **Mac mini „M6”** (darwin/arm64, 12 rdzeni): druga stacja; `-test.parallel` najwyżej 6. Między M5 Pro a M6
   wybiera `fuzzboard`: zadanie idzie tam, gdzie skończy się wcześniej.
3. **Synology „StormSyn”** (DS224+, linux/amd64, 4 rdzenie Celeron J4125): gdy obie stacje są niedostępne albo
   przebieg ma biec na linux/amd64; `-test.parallel` najwyżej 4.
4. **Mac właściciela tylko w nocy (00:00–07:00) i na zasilaniu sieciowym**.
5. W pozostałych przypadkach kampania czeka w kolejce (`~/fuzz/queue.sh`, jedna kampania naraz).

Lokalnie zawsze wolno: `go test` z wejściami regresji (bez `-fuzz`) oraz krótki przebieg sprawdzający poprawkę
(≤ 2 min, `-parallel 2`).

## Narzędzie

```sh
go -C tools/fuzz run . -root ../.. -list                       # fuzzery znalezione w module
go -C tools/fuzz run . -root ../.. -pack ../../out/fuzzpack    # binarki darwin/arm64 i linux/amd64, run.sh, out/fuzzpack.tar.gz
tar czf - -C out/fuzzpack . | ssh <stacja> 'mkdir -p ~/fuzz/goauthgo/<commit> && tar xzf - -C ~/fuzz/goauthgo/<commit>'
ssh <stacja> 'nohup ~/fuzz/queue.sh ~/fuzz/goauthgo/<commit> >/dev/null 2>&1 &'
go -C tools/fuzz run . -root ../.. -import journal.tsv         # wiersze ze stacji do tabeli „Przebiegi”
go -C tools/fuzz run . -root ../.. -only ParsePHC -duration 2m -parallel 2   # tylko krótkie sprawdzenie lokalne
```

Paczka zawiera binarki testów zbudowane z `go test -c -fuzz=Fuzz`, czyli z instrumentacją pokrycia. Po starcie
kampanii sprawdzamy początek dziennika fuzzera: ma być `gathering baseline coverage`, a nie
`warning: the test binary was not built with coverage instrumentation`. Reguły rodziny opisują dla M5 Pro budowanie
na stacji ze źródeł (`git archive`); paczka gotowych binarek daje to samo przy tej samej wersji Go i jednym
narzędziu dla obu maszyn. Właściciel dopuścił oba sposoby (2026-12-01); projekt używa paczki.

Do K5 liczą się wiersze tabeli „Przebiegi” z wynikiem „ok”, z czystego drzewa, na commicie kandydata albo na
commicie o tym samym kodzie biblioteki; wiersz z awarią na kodzie kandydata zeruje licznik.

## Fuzzery i niezmienniki

Plan; niezmiennik każdego fuzzera doprecyzuje etap, który go dodaje.

| Fuzzer | Pakiet | Niezmiennik | Od etapu |
|---|---|---|---|
| `FuzzParsePHC` | `password` | bez paniki; napis przyjęty zapisuje się z powrotem bajt w bajt i ma parametry w granicach; odrzucenie ma jeden z trzech kodów `hash-…` i nie powtarza wejścia; haszowanie nie jest uruchamiane | 1 (jest) |
| `FuzzParseCookie` | `session` | bez paniki; wartość ciasteczka o złej długości albo alfabecie nie dociera do magazynu | 3 |
| `FuzzParseForm` | `httpauth` | bez paniki; pola ponad limit rozmiaru dają błąd ze stałym kodem | 4 |
| `FuzzParseOTPAuth` | `totp` | bez paniki; adres przyjęty zapisuje się z powrotem do równoważnego adresu | 6 |

## Znaleziska

| Data | Fuzzer | Wejście | Co pokazało | Poprawka |
|---|---|---|---|---|

## Przebiegi

Ta tabela musi być ostatnia w pliku: `tools/fuzz` dopisuje wiersze na jego końcu.

| Data | Commit | Host i sprzęt | Fuzzer | Czas zegarowy | Wykonania | Wynik |
|---|---|---|---|---|---|---|
