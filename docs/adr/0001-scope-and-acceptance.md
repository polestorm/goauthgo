# ADR 0001: zakres i kryteria gotowości

Stan: **przyjęte przez właściciela 2026-12-10** (propozycja z 2026-11-30; zmiany po niej zapisują ADR 0003–0009).

## Kontekst

Aplikacje rodziny instalowane u klientów (on-premise, często w intranecie) prowadzą własne konta. Każda pisze od nowa
hasła, sesje, CSRF i blokady, a w branżach regulowanych musi jeszcze wykazać zgodność z Part 11 §11.300 i Aneksem 11
pkt 12 oraz udowodnić, że podpis elektroniczny poprzedza ponowne uwierzytelnienie. Biblioteki Go pokrywają po kawałku
(sesje, CSRF, TOTP osobno), bez wspólnego modelu zdarzeń i bez dowodu pokrycia wymagań ASVS.

## Decyzja (proponowana)

1. **Konta i dane logowania** (`account`): niezmienny identyfikator konta oddzielony od identyfikatora logowania
   (e-mail po normalizacji: wielkość liter części domenowej, NFC, bez zmian części lokalnej poza opcją); stan konta
   (aktywne, zablokowane czasowo, zablokowane przez administratora, dezaktywowane); ponowne przypisanie adresu
   dezaktywowanego konta tylko jawną operacją ze zdarzeniem. Magazyn przez interfejs.
2. **Hasła** (`password`): Argon2id (RFC 9106) w formacie PHC; weryfikacja istniejących haszy `gopasshashgo`;
   przehaszowanie na bieżące parametry przy udanym logowaniu; polityka według NIST SP 800-63B-4 (minimalna długość
   zależna od tego, czy włączony jest drugi składnik, długość maksymalna ≥ 64, bez reguł składu, sprawdzenie
   z listą haseł popularnych i wyciekłych w trybie offline); bez wygasania i bez historii haseł (wycofane z wersji 1
   decyzją z 2026-12-10, ADR 0008; propozycja wymieniała je jako opcje); ograniczenie równoległych haszowań.
3. **Sesje** (`session`): identyfikator 256 bitów z `crypto/rand`, w magazynie tylko skrót; ciasteczko `__Host-`,
   `HttpOnly`, `Secure`, `SameSite=Lax` (opcja `Strict`); limit bezczynności i limit bezwzględny; nowy identyfikator po
   zalogowaniu i po zmianie uprawnień; wylogowanie z jednej i ze wszystkich sesji; lista aktywnych sesji konta.
4. **CSRF** (`csrf`): `net/http.CrossOriginProtection` (nagłówki Fetch Metadata i `Origin`) jako pierwsza linia;
   token synchronizujący związany z sesją, włączony domyślnie (ADR 0003 pkt 2), przekazywany też nagłówkiem dla HTMX.
5. **Ograniczanie prób** (`throttle`): licznik na konto i na adres sieciowy z narastającym opóźnieniem; blokada
   czasowa i administracyjna według polityki; odpowiedzi bez wyliczania kont (ten sam komunikat, porównywalny czas
   dzięki haszowaniu atrapy).
6. **Drugi składnik** (`totp`): TOTP (RFC 6238, SHA-1 dla zgodności z aplikacjami, opcja SHA-256), zapis przez adres
   `otpauth://` (QR rysuje aplikacja), okno ±1 krok, ochrona przed powtórzeniem kodu, kody zapasowe przechowywane jako
   skróty. WebAuthn po v1 (pytanie 3).
7. **Odzyskiwanie** (`reset`): jednorazowy token (skrót w magazynie, ważność domyślnie 30 min), wysyłka przez
   interfejs poczty wywołującego, po resecie wylogowanie wszystkich sesji; reset przez administratora z wymuszoną
   zmianą hasła przy logowaniu.
8. **Ponowne uwierzytelnienie** (`reauth`): sprawdzenie wszystkich składników w bieżącej sesji, z wynikiem: sposób
   (np. `password+totp`) i czas; liczenie nieudanych prób osobno od logowania; adapter do interfejsu `gosigngo`.
9. **Zdarzenia** (`event`): każde zdarzenie bezpieczeństwa (logowanie udane i nieudane, blokada, wylogowanie,
   wygaśnięcie sesji, zmiana hasła, włączenie TOTP, reset, ponowne uwierzytelnienie, zmiana adresu, ponowne
   przypisanie) ze stałym kodem, kontem (jeśli znane), sesją i adresem, przekazywane do haka wywołującego (ścieżka
   audytu). Bez sekretów.
10. **Pośrednik `net/http`** (`httpauth`): wczytanie sesji, wymaganie zalogowania, przedłużenie bezczynności, przekierowanie
    i odpowiedź HTMX (`HX-Redirect`) po wygaśnięciu.
11. **Poza zakresem v1:** uprawnienia (osobny moduł), OIDC, SAML, LDAP, WebAuthn, szablony ekranów (aplikacja),
    nagłówki bezpieczeństwa poza CSRF (pytanie 4).

## Kryteria gotowości

Tabela K1–K9 z miarami: `.claude/CLAUDE.md` (skrót) — miary są wiążące w brzmieniu z tego pliku po potwierdzeniu ADR.

Wersje norm w K1 (dopisane w etapie 0, 2026-11-30, razem z resztą propozycji do potwierdzenia): **OWASP ASVS 5.0.0**
(commit tagu `v5.0.0_release`, `testdata/sources.json`), poziomy 1 i 2 rozdziałów V6 i V7 oraz wymagania CSRF
V3.3.1–V3.3.4 i V3.5.1–V3.5.3; **NIST SP 800-63B-4** (Revision 4) w zakresie AAL1 i AAL2 dla składników, które
biblioteka daje; **21 CFR Part 11 §11.300** lit. (a)–(e); **EU GMP Aneks 11** (2011) pkt 12.1–12.4. Dokładne listy
punktów trzyma `TestStandardsCoverage`; ich zmiana to zmiana tego ADR. Zakres i pominięcia z powodami opisuje
`requirements/standards.md`. Rozbieżności między normami rozstrzyga ADR 0003 (AAL2 z wyjątkiem `CR-013`, token
CSRF domyślnie, hasło bez normalizacji).

## Konsekwencje

+ jedna, zwalidowana ścieżka uwierzytelniania dla aplikacji rodziny; dowód pokrycia ASVS, NIST i Part 11;
+ zdarzenia w jednym formacie zasilają ścieżkę audytu i rejestr logowań;
− magazyn kont i sesji po stronie wywołującego (interfejsy); domyślna implementacja SQL jest pytaniem 2;
− własne Argon2id (ADR 0002) to kod kryptograficzny do utrzymania; mitygacja: wektory RFC i porównanie z `x/crypto`.
