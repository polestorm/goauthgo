# Pytania otwarte

1. ~~**Argon2id: własny czy `golang.org/x/crypto/argon2`.**~~ Rozstrzygnięte 2026-11-30: ADR 0002 (własny). Biblioteka standardowa nie ma Argon2 ani BLAKE2b.
   `x/crypto` utrzymuje zespół Go, ale to zależność spoza biblioteki standardowej. Własna implementacja z RFC 9106
   i RFC 7693 to ok. 400–600 linii, sprawdzalna wektorami i porównaniem z `x/crypto` jako czarną skrzynką; zasada „I”
   ROADIE przemawia za własną. Rekomendacja: własna, z `x/crypto` tylko w `tools/compare`. Decyzja właściciela przed
   etapem 0.
2. ~~**Magazyn.**~~ Rozstrzygnięte 2026-12-04: ADR 0005 (`sqlstore` w bibliotece, zgodnie z rekomendacją). Biblioteka definiuje interfejsy (`AccountStore`, `SessionStore`, `TokenStore`, `ThrottleStore`).
   Czy dostarczamy implementację SQL na `database/sql` (biblioteka standardowa; sterownik i połączenie od wywołującego)
   z migracjami dla PostgreSQL? Rekomendacja: tak, w podpakiecie `sqlstore`, testowana na PostgreSQL 16–18 w osobnym
   module testów.
3. ~~**WebAuthn (passkeys).**~~ Rozstrzygnięte 2026-12-11: ADR 0011 pkt 1 (po wersji 1, zgodnie z rekomendacją). Silniejszy od TOTP, odporny na phishing; wymaga CBOR, COSE i weryfikacji poświadczeń.
   Rekomendacja: po v1, jako osobny etap, jeśli odbiorca poprosi.
4. ~~**Nagłówki bezpieczeństwa.**~~ Rozstrzygnięte 2026-12-11: ADR 0011 pkt 2 (sprawa aplikacji, `CR-020`; inaczej niż rekomendacja niżej). CSP, HSTS, `X-Content-Type-Options`, `Referrer-Policy`: czy goauthgo daje gotowy
   pośrednik, czy to sprawa aplikacji? Rekomendacja: mały pośrednik z bezpiecznymi wartościami domyślnymi w osobnym
   podpakiecie, bo każda aplikacja rodziny ich potrzebuje.
5. ~~**Lista haseł zakazanych.**~~ Rozstrzygnięte 2026-12-01: ADR 0004 pkt 2 (zgodnie z rekomendacją). Skąd i na jakiej licencji (np. listy popularnych haseł z projektów otwartych, zrzut
   skrótów k-anonimowych Have I Been Pwned)? Wymaga pracy offline (intranet). Rekomendacja: lista popularnych haseł
   na licencji otwartej, osadzona w binarce, z możliwością podania własnej przez wywołującego.
6. ~~**Okresowa zmiana hasła.**~~ Rozstrzygnięte 2026-12-10: ADR 0008 (wersja 1 nie ma wygasania haseł). NIST jej odradza, a część procedur klientów i audytorów jej oczekuje (Part 11 §11.300(b)
   mówi o okresowym przeglądzie). Rekomendacja: opcja wyłączona domyślnie, a w dokumentacji uzasadnienie z NIST do
   przedstawienia audytorowi.

Pytania 7–11 powstały przy pisaniu mapy norm w etapie 0 (2026-11-30, `requirements/standards.md`, „Uwagi do
przeglądu”).

7. ~~**AAL2 bez opcji odpornej na phishing.**~~ Rozstrzygnięte 2026-12-01: ADR 0003 pkt 1 (zgodnie z rekomendacją). NIST SP 800-63B-4 pkt 2.2.2 wymaga, żeby weryfikator na AAL2 oferował
   taką opcję; hasło z TOTP jej nie daje, a WebAuthn jest poza v1 (pytanie 3). K1 mówi „AAL1 i AAL2”. Rekomendacja:
   v1 deklaruje AAL1 w całości i AAL2 z jednym jawnym wyjątkiem przypisanym wywołującemu (`CR-013`), zapisanym
   w README w części o słabościach; WebAuthn podnosi to po v1.
8. ~~**Token CSRF domyślnie.**~~ Rozstrzygnięte 2026-12-01: ADR 0003 pkt 2 (token włączony domyślnie). NIST pkt 5.1 wymaga identyfikatora sesji w treści żądań POST i PUT, a ADR 0001 pkt 4
   czyni token opcją obok `CrossOriginProtection`. Rekomendacja: token włączony domyślnie (pole formularza albo
   nagłówek dla HTMX), z możliwością wyłączenia i odnotowaniem odstępstwa od NIST.
9. ~~**Normalizacja hasła.**~~ Rozstrzygnięte 2026-12-01: ADR 0003 pkt 3 (bez normalizacji domyślnie). ASVS V6.2.8 każe weryfikować hasło dokładnie tak, jak otrzymano; NIST pkt 3.1.1.2 zaleca
   NFC przed haszowaniem. Hasze `gopasshashgo` liczono bez normalizacji. Rekomendacja: bez normalizacji domyślnie
   (zgodność z istniejącymi haszami i z ASVS), NFC jako opcja dla nowych instalacji.
10. ~~**Dodatkowa operacja z tajnym kluczem („pieprz”).**~~ Rozstrzygnięte 2026-12-11: ADR 0010 (poza wersją 1). NIST pkt 3.1.1.2 zaleca ją (SHOULD); ADR 0001 jej nie
    wymienia. Rekomendacja: opcja, klucz od wywołującego, poza v1, jeśli pierwszy odbiorca jej nie potrzebuje.
    Właściciel 2026-12-01: bez decyzji; nie blokuje etapów 1–3, wraca przy przeglądzie wymagań etapu 2.
11. ~~**Plik `htmx.min.js` w `cmd/demo`.**~~ Rozstrzygnięte 2026-12-04: ADR 0006 (pobierany, zgodnie z rekomendacją). Aplikacja demonstracyjna ma działać bez sieci, więc HTMX (licencja 0BSD)
    trzeba albo osadzić w repozytorium z wpisem w `NOTICE`, albo pobierać narzędziem `tools/fetch` i podawać ścieżką.
    Potrzebne od etapu 4. Rekomendacja: pobierać (`testdata/fetched/`), bo cudzego kodu nie trzymamy w repozytorium.
    Właściciel 2026-12-01: bez decyzji; wraca na początku etapu 4.

Pytanie 12 powstało w etapie 1 (2026-12-01).

12. ~~**Normalizacja NFC bez zależności.**~~ Rozstrzygnięte 2026-12-01: ADR 0004 pkt 1 (możliwość (a), także dla identyfikatora logowania). Biblioteka standardowa Go nie ma normalizacji Unicode (jest w
    `golang.org/x/text`, czyli poza modułem bez zależności). Dotyczy to opcji NFC dla haseł (ADR 0003 pkt 3) i,
    ważniejsze, normalizacji adresu e-mail jako identyfikatora logowania (ADR 0001 pkt 1, etap 3). Możliwości:
    (a) funkcja normalizująca podawana przez wywołującego (aplikacja ma `x/text`), domyślnie brak; (b) własna
    normalizacja z tablic Unicode generowanych narzędziem z plików UCD (kilkaset wierszy kodu i tablice do
    odświeżania z każdą wersją Unicode); (c) rezygnacja z NFC i porównywanie bajtów. Rekomendacja: (a) dla haseł
    już teraz (tak zapisano `PWD-007`), a dla identyfikatora logowania decyzja przed etapem 3, z rekomendacją (a)
    i ostrzeżeniem w dokumentacji, że bez normalizacji dwa zapisy tego samego adresu to dwa identyfikatory.

Pytanie 13 powstało w etapie 6 (2026-12-07).

13. ~~**Domyślne okno kodu TOTP.**~~ Rozstrzygnięte 2026-12-09: ADR 0007 (±1 okres, zgodnie z rekomendacją). ADR 0001 pkt 6 mówi „okno ±1 krok”, co zgadza się z RFC 6238 pkt 5.2 i NIST
    pkt 3.1.4.2, ale kod jest wtedy przyjmowany do 90 s od początku swojego okresu, a ASVS V6.5.5 mówi o czasie
    życia najwyżej 30 s. Możliwości wartości domyślnej: (a) ±1 okres (jak w ADR 0001; toleruje zegar telefonu
    odchylony o pół minuty w obie strony); (b) bieżący i poprzedni okres (toleruje wpisywanie i opóźnienie, nie
    toleruje spieszącego zegara; kod do 60 s); (c) tylko bieżący okres (ścisłe ASVS; użytkownik, który wpisze kod
    w ostatniej sekundzie, dostanie odmowę). Stan: zaimplementowano (a) z opcją (c); (b) wymagałoby okna
    niesymetrycznego. Rekomendacja: (a), z uzasadnieniem odstępstwa od ASVS w dokumentacji dla audytora.

Pytania 14–16 powstały w etapie 9 (2026-12-10).

14. ~~**Historia haseł (`PWD-014`).**~~ Rozstrzygnięte 2026-12-10: ADR 0008 (wycofana z wersji 1). Szkic z etapu 0 przewiduje opcję „zakaz powtórzenia ostatnich N haseł”. Żaden
    punkt mapy norm jej nie wymaga (NIST SP 800-63B-4 odradza reguły, które skłaniają do haseł pochodnych; ASVS 5.0.0
    nie ma takiego wymagania), a kosztuje nową tabelę, migrację i interfejs magazynu. Rekomendacja: wycofać
    z wersji 1 i usunąć szkic; wrócić, gdy poprosi o to odbiorca.
15. ~~**Skan OWASP ZAP (druga połowa K3).**~~ Rozstrzygnięte 2026-12-10: ADR 0009 (wariant a). Na maszynie roboczej nie ma ZAP, Javy ani Dockera. Możliwości: (a) pobrać
    ZAP z własnym środowiskiem Javy do `out/` narzędziem `tools/zap`, tak jak `tools/pgtest` pobiera PostgreSQL;
    (b) uruchamiać skan tylko w CI obrazem `zaproxy` (wymaga działającego GitHub Actions); (c) skan robi odbiorca.
    Rekomendacja: (a), z sumą kontrolną w `testdata/sources.json`. Wymaga zgody właściciela na pobranie.
16. ~~**Automatyczny test e2e w przeglądarce (K8).**~~ Rozstrzygnięte 2026-12-10: ADR 0009 (`tools/e2e`). Testy HTTP `cmd/demo` nie wykonują JavaScriptu, więc HTMX
    sprawdza dziś tylko ręczny przebieg w Chrome. Automat wymaga sterownika przeglądarki (zależność w osobnym
    module `tools/e2e`, np. protokół DevTools) i przeglądarki na maszynie oraz w CI. Rekomendacja: osobny moduł
    z jedną zależnością, uruchamiany lokalnie i w CI; do decyzji właściciela, bo to nowa zależność narzędziowa.
