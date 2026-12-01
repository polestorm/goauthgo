# ADR 0003: rozbieżności między normami a zakresem v1

Stan: **przyjęte przez właściciela 2026-12-01** (odpowiedzi na pytania 7, 8 i 9 z `open-questions.md`).

## Kontekst

Mapa norm z etapu 0 (`requirements/standards.md`) pokazała trzy miejsca, w których ASVS 5.0.0, NIST SP 800-63B-4
i ADR 0001 nie dają się spełnić naraz albo w których zakres v1 nie wystarcza do pełnej zgodności.

## Decyzja

1. **AAL2 z jednym jawnym wyjątkiem.** NIST pkt 2.2.2 wymaga, żeby weryfikator na AAL2 oferował opcję odporną na
   phishing. Hasło z TOTP jej nie daje, a WebAuthn jest poza v1 (pytanie 3). Wersja 1 deklaruje AAL1 w całości
   i AAL2 z tym jednym wyjątkiem, przypisanym wywołującemu (`CR-013`) i zapisanym w README w części o słabościach.
   WebAuthn usuwa wyjątek po v1.
2. **Token CSRF włączony domyślnie.** NIST pkt 5.1 wymaga identyfikatora sesji w treści żądań POST i PUT. Token
   synchronizujący związany z sesją jest więc domyślnie wymagany obok `net/http.CrossOriginProtection`, przyjmowany
   z pola formularza albo z nagłówka (HTMX). Wywołujący może go wyłączyć; dokumentacja opcji nazywa to odstępstwem
   od NIST pkt 5.1. Zmienia to ADR 0001 pkt 4, który czynił token opcją.
3. **Hasło bez normalizacji domyślnie.** ASVS V6.2.8 każe weryfikować hasło dokładnie tak, jak otrzymano; NIST
   pkt 3.1.1.2 normalizację NFC tylko zaleca (SHOULD). Hasze `gopasshashgo` liczono bez normalizacji i muszą się
   weryfikować bez zmiany. Domyślnie haszowane są więc bajty hasła w otrzymanej postaci; NFC jest opcją dla nowych
   instalacji, ustawianą raz i zapisaną w dokumentacji jako nieodwracalna dla istniejących haszy.
   Doprecyzowanie z etapu 1 (2026-12-01): biblioteka standardowa Go nie ma normalizacji Unicode, więc w module bez
   zależności opcja ma postać „wywołujący normalizuje hasło przed przekazaniem” (`PWD-007`); czy biblioteka ma
   dostać własną normalizację, rozstrzygnie pytanie 12.

## Konsekwencje

+ zgodność z istniejącymi haszami pierwszego odbiorcy i z ASVS V6.2.8 bez konfiguracji;
+ NIST pkt 5.1 spełniony domyślnie; aplikacja HTMX musi dodać nagłówek z tokenem (pomocnik w `csrf`, przykład
  w `cmd/demo`);
− bez NFC to samo hasło wpisane z dwóch klawiatur może dać różne ciągi bajtów (znaki złożone); dokumentacja to
  opisuje;
− biblioteka nie może twierdzić, że sama spełnia AAL2 w całości, dopóki nie ma WebAuthn.
