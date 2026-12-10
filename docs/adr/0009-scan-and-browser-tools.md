# ADR 0009: skan ZAP i test w przeglądarce jako narzędzia z pobieranymi zależnościami

Stan: **przyjęte przez właściciela 2026-12-10** (odpowiedzi na pytania 15 i 16 z `open-questions.md`, zgodnie
z rekomendacją).

## Decyzja

1. **Skan OWASP ZAP** (druga połowa K3) wykonuje `tools/zap`, osobny moduł bez zależności Go. Pobiera do `out/zap`
   przypięte wydanie ZAP (pakiet „Crossplatform”, Apache 2.0) i środowisko Javy Eclipse Temurin 21 (GPLv2
   z wyjątkiem Classpath); adresy, rozmiary i sumy SHA-256 są w `tools/zap/fetch.go`. Niczego z nich nie trzymamy
   w repozytorium i niczego nie rozprowadzamy. ZAP działa z opcją `-silent`, czyli bez własnych połączeń
   z siecią.
2. **Test e2e w przeglądarce** (K8) to `tools/e2e`, osobny moduł z jedną zależnością bezpośrednią:
   `github.com/chromedp/chromedp` (MIT), sterownikiem Chrome przez protokół DevTools. Przeglądarkę daje maszyna
   (Chrome albo Chromium). Moduł biblioteki nadal nie ma zależności.

## Jak skanujemy

- `cmd/demo` biegnie po HTTPS z certyfikatem wystawionym na czas skanu, bo ciasteczko sesji ma `Secure`.
- Dwa przebiegi. Zalogowany: pająk, skan pasywny i aktywny stron konta, bez formularzy sprawdzających hasło albo
  kod (logowanie, wylogowanie, potwierdzenie tożsamości, zmiana hasła, potwierdzenie generatora, reset). Aktywny
  skaner wysyła do nich setki błędnych haseł, a biblioteka zgodnie z przeznaczeniem kończy wtedy sesję i blokuje
  konto, więc skan straciłby dostęp do reszty. Niezalogowany: wszystko, co widzi gość, razem z logowaniem
  i resetem.
- Wynik negatywny to ostrzeżenie o ryzyku wysokim albo średnim. Podsumowanie przebiegu (wersja ZAP, commit,
  liczba żądań, zdarzenia zgłoszone przez demo, ostrzeżenia) zapisujemy w `docs/results/zap-<data>.txt`.

## Skutki

- Formularze z hasłem wewnątrz sesji nie są skanowane aktywnie. Ich obsługę wejścia sprawdzają testy biblioteki
  i katalog ataków; logowanie, które idzie tą samą drogą do `flow`, jest skanowane w przebiegu niezalogowanym.
- Skan trwa około 5 minut i pobiera za pierwszym razem około 340 MB, więc nie biegnie w CI przy każdej zmianie;
  uruchamiamy go lokalnie przed wydaniem i po zmianie `cmd/demo`, `httpauth` albo `csrf`. Test `tools/e2e` biegnie
  w CI.
- Nowa wersja ZAP albo Javy to zmiana stałych i sum w `tools/zap/fetch.go` oraz ponowny skan.
