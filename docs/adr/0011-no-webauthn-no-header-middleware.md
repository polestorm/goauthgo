# ADR 0011: wersja 1 nie ma WebAuthn ani pośrednika nagłówków bezpieczeństwa

Stan: **przyjęte przez właściciela 2026-12-11** (odpowiedź na pytania 3 i 4 z `open-questions.md`; pytanie 3
zgodnie z rekomendacją z 2026-11-30, pytanie 4 inaczej niż rekomendacja z 2026-11-30, zgodnie z zaleceniem
z 2026-12-11).

## Decyzja

1. **WebAuthn (passkeys)** nie wchodzi do wersji 1. Wraca jako osobny etap z własnym ADR, gdy odbiorca o niego
   poprosi.
2. **Nagłówki bezpieczeństwa** (`Content-Security-Policy`, `Strict-Transport-Security`,
   `X-Content-Type-Options`, `Referrer-Policy`) ustawia aplikacja. Biblioteka nie daje do nich pośrednika;
   obowiązek zapisuje `CR-020` w `docs/caller-responsibilities.md`, a `cmd/demo` pokazuje przykład.

## Powody

- WebAuthn wymaga CBOR, COSE i weryfikacji poświadczeń: to duży osobny etap, a pierwszy odbiorca go nie
  potrzebuje. Skutek dla zgodności jest już zapisany w ADR 0003 pkt 1 (bez opcji odpornej na phishing biblioteka
  nie deklaruje sama AAL2 w całości).
- Pośrednik nagłówków byłby nowym publicznym API dodanym tuż przed wydaniem. Najważniejszy z nagłówków, CSP,
  zależy od stron aplikacji (skrypty, style, ramki), więc bezpieczna wartość domyślna albo psuje aplikację, albo
  nic nie daje. Nagłówki nie należą też do uwierzytelniania: rozdział ASVS V3.4 jest poza zakresem mapy norm.
- Rekomendacja z 2026-11-30 („mały pośrednik w osobnym podpakiecie, bo każda aplikacja rodziny ich potrzebuje”)
  zostaje pomysłem na osobny, mały projekt rodziny albo na wersję po 1.

## Skutki

- Aplikacja bez tych nagłówków nie traci nic z ochrony, którą daje biblioteka (ciasteczko `__Host-`, `Secure`,
  `HttpOnly`, kontrola pochodzenia, token CSRF), ale skan taki jak ZAP zgłosi ich brak; w `cmd/demo` skan
  z 2026-12-10 znalazł właśnie brak HSTS.
- Pytań bez decyzji w `open-questions.md` nie ma.
