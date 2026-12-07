# Wymagania: ograniczanie prób

Status: przyjęte

Przyjęte w etapie 5 (2026-12-07) po przeglądzie z tekstem NIST SP 800-63B-4 pkt 3.2.2 i ASVS 5.0.0 V6.1.1, V6.3.1
i V6.3.8 (brzmienie sprawdzone 2026-12-07).

| Id | Wymaganie |
|---|---|
| THR-001 | Kolejne nieudane próby są liczone osobno dla każdego składnika każdego loginu. Próba jest liczona przed sprawdzeniem hasła, więc z równoczesnych żądań przechodzi tylko tyle, ile wynika z licznika. Po trzech darmowych próbach każda kolejna porażka wydłuża czekanie (30 s, podwajane do godziny); próba w czasie czekania jest odrzucana bez haszowania i nie jest liczona. Po osiągnięciu limitu (domyślnie 100, konfigurowalny od 1 do 100, czyli do górnej granicy NIST) składnik jest zablokowany. Wszystkie wartości są parametrami polityki. |
| THR-002 | Nieudane próby są liczone także na adres klienta, niezależnie od konta (jedno hasło próbowane na wielu kontach). Po dziesięciu darmowych porażkach adres dostaje narastające opóźnienie (5 s, podwajane do 15 minut), nigdy blokadę; licznik wygasa po 30 minutach bez porażki, a udane logowanie go nie zeruje. Adres podaje aplikacja (domyślnie adres połączenia). |
| THR-003 | Opóźnienie mija samo; blokadę po osiągnięciu limitu zdejmuje tylko jawny reset licznika (administrator, wymiana składnika po resecie hasła), a sprzątanie nieużywanych liczników jej nie usuwa. Obca osoba może opóźniać cudze logowanie, ale przy polityce domyślnej do blokady potrzebuje prawie czterech dób ciągłych prób, a każde udane logowanie właściciela zeruje licznik. |
| THR-004 | Udane uwierzytelnienie zeruje licznik użytego składnika; licznika adresu nie zeruje. |
| THR-005 | Odpowiedź na nieudane logowanie jest taka sama dla loginu bez konta, konta zablokowanego, zamkniętego, bez hasła i dla błędnego hasła: ten sam kod i komunikat oraz jedno haszowanie w każdym przypadku (skrót atrapy o bieżących parametrach), więc czas odpowiedzi jest porównywalny (test: mediany różnią się mniej niż dwukrotnie). Liczniki są prowadzone według loginu, więc opóźnienia i blokady też nie zdradzają, czy konto istnieje. Znane ograniczenie: konto ze skrótem o parametrach innych niż bieżące odpowiada w innym czasie do pierwszego udanego logowania właściciela. |

Przyjęte w etapie 6 (2026-12-07), z drugim składnikiem.

| Id | Wymaganie |
|---|---|
| THR-006 | Błędne kody jednorazowe i błędne kody zapasowe są liczone tym samym mechanizmem co hasła, osobnymi licznikami na konto (`totp`, `backup`) i na adres: opóźnienia, blokada po limicie, zerowanie po sukcesie. Blokada kodu jednorazowego nie blokuje kodów zapasowych ani hasła. Tokeny resetu i ponowne uwierzytelnienie dostaną swoje liczniki w etapach 7 i 8 (`RST`, `REA`). |

Status: szkic

Szkic z etapu 0 (2026-11-30); `THR-007` należy do przeglądu dokumentacji w etapie 9.
Prośba o reset hasła z `THR-005` w pierwotnym brzmieniu należy do `RST` (etap 7).

| Id | Wymaganie |
|---|---|
| THR-007 | Dokumentacja opisuje każdy mechanizm ograniczania prób, jego parametry, wartości domyślne i sposób ochrony przed złośliwym blokowaniem kont. |
