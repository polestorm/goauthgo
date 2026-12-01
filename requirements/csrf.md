# Wymagania: CSRF

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z W3C Fetch Metadata, dokumentacją `net/http.CrossOriginProtection`
i ASVS V3.5 na początku etapu 4.

| Id | Wymaganie |
|---|---|
| CSRF-001 | Pośrednik odrzuca kodem 403 każde żądanie metodą inną niż bezpieczna (GET, HEAD, OPTIONS), które pochodzi z innej witryny, na podstawie `Sec-Fetch-Site` i `Origin` (`net/http.CrossOriginProtection`). |
| CSRF-002 | Operacje biblioteki zmieniające stan (logowanie, wylogowanie, zmiana hasła, ustawienia TOTP, reset) są dostępne tylko metodami innymi niż bezpieczne. |
| CSRF-003 | Token synchronizujący związany z sesją jest domyślnie wymagany w każdym żądaniu metodą inną niż bezpieczna; jest przyjmowany z pola formularza albo z nagłówka (HTMX) i porównywany w czasie stałym. Wywołujący może go wyłączyć (odstępstwo od NIST pkt 5.1, ADR 0003 pkt 2). |
| CSRF-004 | Żądanie HTMX z tej samej witryny przechodzi; po wygaśnięciu sesji żądanie HTMX dostaje odpowiedź z `HX-Redirect`, a zwykłe żądanie przekierowanie. |
