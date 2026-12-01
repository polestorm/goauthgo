# Wymagania: ograniczanie prób

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z NIST SP 800-63B-4 pkt 3.2.2 i ASVS V6.1 i V6.3 na początku etapu 5.

| Id | Wymaganie |
|---|---|
| THR-001 | Kolejne nieudane próby na jednym koncie są liczone osobno dla każdego składnika; po każdej opóźnienie przed następną rośnie, a po osiągnięciu limitu (domyślny poniżej górnej granicy NIST: 100) składnik jest blokowany. |
| THR-002 | Nieudane próby są liczone także na adres sieciowy, niezależnie od konta (credential stuffing); po przekroczeniu progu adres dostaje narastające opóźnienie. |
| THR-003 | Blokada czasowa wygasa sama; blokadę administracyjną zdejmuje tylko administrator. Domyślna polityka nie pozwala obcej osobie trwale zablokować cudzego konta samymi nieudanymi próbami. |
| THR-004 | Udane uwierzytelnienie zeruje liczniki użytych składników. |
| THR-005 | Odpowiedź na nieudane logowanie i na prośbę o reset jest taka sama dla konta nieistniejącego, nieaktywnego i dla błędnego hasła: ten sam kod wyniku i czas w granicy zmierzonej tolerancji (haszowanie atrapy). |
| THR-006 | Te same liczniki i limity obejmują kody TOTP, kody zapasowe, tokeny resetu i ponowne uwierzytelnienie. |
| THR-007 | Dokumentacja opisuje każdy mechanizm ograniczania prób, jego parametry, wartości domyślne i sposób ochrony przed złośliwym blokowaniem kont. |
