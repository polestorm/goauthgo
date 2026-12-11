# Dziennik fuzzingu

Kryterium K5 (ADR 0001): fuzzery `FuzzParse*` bez paniki i bez naruszenia niezmienników przez co najmniej 24 h
łącznie na kandydacie do wydania. Kampanię prowadzi `tools/fuzz` (przeniesione z `gosigngo` w etapie 0); każdy
przebieg dopisuje tu jeden wiersz. Stan z 2026-12-04: pierwsza kampania
`FuzzParsePHC` (25 h zegarowych, 6 procesów, stacja M6, commit `aa44f34`, 29 mld wykonań) skończyła się bez
znalezisk; wiersz jest w tabeli „Przebiegi”. Pakiet `password` zmienił się potem w etapie 2 (parser PHC bez zmian),
więc o zaliczeniu do K5 zdecyduje porównanie kodu z kandydatem do wydania. `FuzzParseCookie` (etap 3) przeszedł
lokalny przebieg sprawdzający (45 s, `-parallel 2`, bez znalezisk). Kampanię obu fuzzerów na commicie `b599f27`
biegła 2026-12-05 na M5 Pro: każdy fuzzer 6 procesów przez 4 h, czyli 24 h rdzenia, bez znalezisk (wiersze w tabeli
„Przebiegi”; `FuzzParsePHC` gathering baseline coverage potwierdzone w dzienniku stacji). `FuzzParseForm`
(etap 4) przeszedł lokalny przebieg sprawdzający (45 s, `-parallel 2`, bez znalezisk). Kampanię trzech fuzzerów
na commicie `0e2f8ad` biegła 2026-12-07 i 08 na M6: każdy 2 procesy przez 12 h, czyli 24 h rdzenia, bez
znalezisk (wiersze w tabeli „Przebiegi”; `gathering baseline coverage` w dziennikach wszystkich trzech; nowych
wejść powodujących błąd nie ma, więc do `testdata/fuzz` nic nie doszło). `FuzzParseOTPAuth` (etap 6) miał dotąd tylko lokalny przebieg
sprawdzający (60 s, `-parallel 2`, bez znalezisk). Kampania wszystkich czterech fuzzerów na commicie `e42c6af`
(etapy 7 i 8) biegła 2026-12-09 i 10 na M5 Pro, każdy 3 procesy przez 8 h (24 h rdzenia), z instrumentacją
pokrycia. `FuzzParsePHC`, `FuzzParseCookie` i `FuzzParseForm` skończyły bez znalezisk. `FuzzParseOTPAuth` po
niecałych 6 minutach znalazł naruszenie niezmiennika (tabela „Znaleziska”); poprawka z 2026-12-10 przeszła lokalny
przebieg sprawdzający (100 s, `-parallel 2`), a pełna kampania tego fuzzera na commicie `878de5a` (6 procesów
przez 4 h, 24 h rdzenia) biegła na M5 Pro 2026-12-10 od 11:33 do 15:33 i skończyła się bez znalezisk (4,1 mld
wykonań, `gathering baseline coverage` w dzienniku, nowych wejść powodujących błąd nie ma). Pakiet `totp` nie
zmienił się od `878de5a`, a `password` i `csrf` od `e42c6af`. Pakiet `session` zmienił się w `e9026b6` (lista
i limit sesji), więc `FuzzParseCookie` biegł jeszcze raz na `a7c7b64` (M5 Pro, 2026-12-11 od 07:35 do 09:35,
12 procesów przez 2 h, 24 h rdzenia, 2,6 mld wykonań, z instrumentacją pokrycia) i skończył bez znalezisk.
**Stan dla wydania `v0.1.0`: każdy z czterech fuzzerów ma 24 h rdzenia z wynikiem „ok” na kodzie swojego pakietu
takim jak w wydaniu** (`FuzzParsePHC` i `FuzzParseForm` na `e42c6af`, `FuzzParseOTPAuth` na `878de5a`,
`FuzzParseCookie` na `a7c7b64`).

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

Od 2026-12-04 zadania dla stacji M5 Pro i M6 składa wspólny skrypt rodziny (`fuzzboard/mkjob.sh`, reguły
w `~/.claude/CLAUDE.md`): źródła z `git archive`, binarki budowane na stacji z `-fuzz=Fuzz`, czas liczony
w godzinach rdzenia (procesy × czas zegarowy), osobno dla każdego fuzzera. `tools/fuzz` zostaje do listy fuzzerów,
krótkich przebiegów lokalnych, paczki dla Synology (bez Go na miejscu) i dopisywania wierszy dziennika.

```sh
sh ~/Documents/Projects/fuzzboard/mkjob.sh <katalog> m5-pro goauthgo 6 240 password:FuzzParsePHC session:FuzzParseCookie
```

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
| `FuzzParseCookie` | `session` | bez paniki; dowolny nagłówek `Cookie` nie daje sesji; do magazynu dociera tylko wartość, którą biblioteka mogła wystawić (43 znaki alfabetu Base64 URL, postać kanoniczna) | 3 (jest) |
| `FuzzParseForm` | `csrf` | bez paniki; wynik to brak błędu albo jeden z kodów tokenu i formularza; treść ponad limit nie przechodzi; brak błędu oznacza formularz z dokładnie tokenem sesji | 4 (jest) |
| `FuzzParseOTPAuth` | `totp` | bez paniki; odrzucenie ma stały kod i nie zwraca danych; adres przyjęty daje klucz w granicach, a adres zbudowany z tego klucza czyta się z powrotem do tego samego klucza | 6 (jest) |

## Znaleziska

| Data | Fuzzer | Wejście | Co pokazało | Poprawka |
|---|---|---|---|---|
| 2026-12-09 | `FuzzParseOTPAuth` | `totp/testdata/fuzz/FuzzParseOTPAuth/47f62bead4e99f4f` (adres z 680 niezakodowanymi spacjami w nazwie konta) | `ParseURI` przyjmował adres, którego klucz `Key.URI` zapisywał jako adres dłuższy niż limit czytania 2048 znaków (spacja zajmuje po zakodowaniu trzy znaki), więc własnego zapisu biblioteka nie umiała przeczytać. Bez paniki i bez wycieku; aplikacja z bardzo długim loginem dostałaby adres nie do odczytania | 2026-12-10: granice klucza `MaxNameLength` (255 bajtów nazwy) i `MaxSecretLength` (128 bajtów sekretu) po obu stronach, limit czytania 4096 znaków, test `TestURIBounds` |

## Przebiegi

Ta tabela musi być ostatnia w pliku: `tools/fuzz` dopisuje wiersze na jego końcu.

| Data | Commit | Host i sprzęt | Fuzzer | Czas zegarowy | Wykonania | Wynik |
|---|---|---|---|---|---|---|
| 2026-12-02 04:11 | `aa44f34` | Mac mini M6 (Apple M6, darwin/arm64), 6 procesów, 150 h rdzenia | `FuzzParsePHC` (./password) | 25h0m0s | 29049173037 | ok |
| 2026-12-05 03:41 | `b599f27` | Mac mini M5 Pro (darwin/arm64), 6 procesów, 24 h rdzenia | `FuzzParsePHC` (./password) | 4h0m0s | 4484833394 | ok |
| 2026-12-05 03:41 | `b599f27` | Mac mini M5 Pro (darwin/arm64), 6 procesów, 24 h rdzenia | `FuzzParseCookie` (./session) | 4h0m0s | 2421084245 | ok |
| 2026-12-07 17:36 | `0e2f8ad` | Mac mini M6 (Apple M6, darwin/arm64), 2 procesy, 24 h rdzenia | `FuzzParsePHC` (./password) | 12h0m1s | 4553913252 | ok |
| 2026-12-07 17:36 | `0e2f8ad` | Mac mini M6 (Apple M6, darwin/arm64), 2 procesy, 24 h rdzenia | `FuzzParseForm` (./csrf) | 12h0m1s | 3029517822 | ok |
| 2026-12-07 17:36 | `0e2f8ad` | Mac mini M6 (Apple M6, darwin/arm64), 2 procesy, 24 h rdzenia | `FuzzParseCookie` (./session) | 12h0m1s | 3048837343 | ok |
| 2026-12-09 20:05 | `e42c6af` | Mac mini M5 Pro (darwin/arm64), 3 procesy, 0,3 h rdzenia | `FuzzParseOTPAuth` (./totp) | 5m50s | 46925124 | **błąd**: wejście `47f62bead4e99f4f` (tabela „Znaleziska”) |
| 2026-12-09 20:05 | `e42c6af` | Mac mini M5 Pro (darwin/arm64), 3 procesy, 24 h rdzenia | `FuzzParsePHC` (./password) | 8h0m1s | 4054429882 | ok |
| 2026-12-09 20:05 | `e42c6af` | Mac mini M5 Pro (darwin/arm64), 3 procesy, 24 h rdzenia | `FuzzParseCookie` (./session) | 8h0m1s | 2447670067 | ok |
| 2026-12-09 20:05 | `e42c6af` | Mac mini M5 Pro (darwin/arm64), 3 procesy, 24 h rdzenia | `FuzzParseForm` (./csrf) | 8h0m1s | 2485946094 | ok |
| 2026-12-10 11:33 | `878de5a` | Mac mini M5 Pro (darwin/arm64), 6 procesów, 24 h rdzenia | `FuzzParseOTPAuth` (./totp) | 4h0m1s | 4129677593 | ok |
| 2026-12-11 07:35 | `a7c7b64` | Mac mini M5 Pro (darwin/arm64), 12 procesów, 24 h rdzenia | `FuzzParseCookie` (./session) | 2h0m1s | 2606921338 | ok |
