# ADR 0007: domyślne okno kodu TOTP to ±1 okres

Stan: **przyjęte przez właściciela 2026-12-09** (odpowiedź na pytanie 13 z `open-questions.md`, zgodnie
z rekomendacją).

## Decyzja

Kod TOTP jest domyślnie przyjmowany w bieżącym okresie oraz w jednym okresie wstecz i jednym naprzód (okres to
30 s). Tak mówi ADR 0001 pkt 6, RFC 6238 pkt 5.2 i NIST SP 800-63B-4 pkt 3.1.4.2. Aplikacja może zawęzić okno do
samego bieżącego okresu (`TOTPWindow: -1`).

## Odstępstwo od ASVS

ASVS 5.0.0 V6.5.5 ogranicza czas życia kodu do 30 s. Przy oknie ±1 kod jest przyjmowany do 90 s od początku
swojego okresu. Odstępstwo przyjmujemy świadomie: okno zerowe odrzuca kod wpisany w ostatniej sekundzie okresu
i każdy kod z telefonu, którego zegar odbiega o więcej niż kilka sekund, a to kończy się wyłączaniem drugiego
składnika przez użytkowników. Ryzyko dłuższego okna ogranicza to, że kod jest przyjmowany raz (`MFA-004`),
a próby są liczone i opóźniane (`THR-006`).

## Skutki

- Mapa norm (`requirements/standards.md`) opisuje V6.5.5 jako spełnione przy `TOTPWindow: -1` i jako jawne
  odstępstwo przy wartości domyślnej; README podaje to wśród znanych ograniczeń.
- Okna niesymetrycznego (bieżący i poprzedni okres) nie dodajemy.
