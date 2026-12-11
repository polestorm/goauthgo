# Normy: śledzalność (K1)

Status: przyjęte

Mapa punktów norm objętych kryterium K1 (ADR 0001) na wymagania biblioteki i obowiązki wywołującego (`CR-nnn`,
`docs/caller-responsibilities.md`). Wiersz z samymi `CR` oznacza punkt w całości po stronie wywołującego. Kolumna
„Treść” jest naszym skrótem po polsku, nie cytatem. Spójność pilnuje `TestStandardsCoverage`
(`internal/project/standards_test.go`).

Mapa jest przyjęta od etapu 9 (2026-12-10): każde wskazane wymaganie jest przyjęte i ma test. Odstępstwa od norm są
w sekcji „Uwagi do przeglądu” i w ADR 0003 i 0007.

## Wersje i zakres

| Norma | Wersja i źródło | Zakres w K1 | Skąd lista punktów |
|---|---|---|---|
| OWASP ASVS | 5.0.0, wykaz wymagań CSV z `github.com/OWASP/ASVS` w commicie tagu `v5.0.0_release` (`testdata/sources.json`, zestaw `asvs`) | poziomy 1 i 2 w rozdziałach V6 (uwierzytelnianie) i V7 (sesje); wymagania CSRF: V3.3.1–V3.3.4 (ciasteczka) i V3.5.1–V3.5.3 | test czyta pobrany plik CSV; lista CSRF jest w teście |
| NIST SP 800-63B-4 | wydanie końcowe (Revision 4), brzmienie sprawdzone 2026-11-30 z `https://pages.nist.gov/800-63-4/sp800-63b.html` | AAL1 i AAL2 dla składników, które biblioteka daje: hasło, TOTP (OTP jednoskładnikowy), kody zapasowe (sekrety lookup), odzyskiwanie, sesje | lista rozdziałów w teście |
| 21 CFR Part 11 | §11.300, brzmienie eCFR sprawdzone 2026-11-30 (`https://www.ecfr.gov/current/title-21/part-11`) | lit. (a)–(e) | lista w teście |
| EU GMP Aneks 11 | wersja z 2011 r. (EudraLex, tom 4) | pkt 12.1–12.4 | lista w teście |

Poza zakresem, z powodem:

- ASVS poziom 3 (m.in. V6.3.5–V6.3.8, V6.4.5–V6.4.6, V6.5.6–V6.5.8, V7.5.3): K1 mówi o poziomie 2. V6.3.8 (brak
  wyliczania kont) i V6.4.6 (administrator nie zna hasła) realizujemy mimo to (`THR-005`, `RST-005`).
- ASVS V3.5.4–V3.5.8: rozdział hostów, `postMessage`, JSONP; nie są wymaganiami CSRF.
- ASVS V11.4.2 (przechowywanie haseł) ma wiersz dodatkowy, choć rozdział V11 nie należy do K1.
- NIST: AAL3 (pkt 2.3), składniki, których biblioteka nie daje (out-of-band pkt 3.1.3, OTP wieloskładnikowy 3.1.5,
  kryptograficzne 3.1.6 i 3.1.7, biometria 3.2.3, atestacja 3.2.4, składniki ograniczone 3.2.9, sekrety aktywacji
  3.2.10, składniki podłączane 3.2.11, eksport kluczy 3.2.13), pkt 3.2.6 (weryfikator i dostawca poświadczeń są tu
  jednym systemem), pkt 4.1.1 (odsyła do SP 800-63A), pkt 4.1.2.2, 4.1.4, 4.2.1.3, 4.2.1.4, 4.2.2.3, pkt 5.1.2
  (tokeny dostępu).

## Uwagi do przeglądu

Rozbieżności znalezione przy pisaniu mapy (2026-11-30); pytania do właściciela są w `docs/adr/open-questions.md`.

1. NIST pkt 2.2.2 wymaga, żeby weryfikator na AAL2 oferował opcję odporną na phishing. Hasło z TOTP jej nie daje,
   a WebAuthn jest poza v1 (pytanie 3). Do tego czasu punkt jest obowiązkiem wywołującego (`CR-013`) i biblioteka nie
   może twierdzić, że sama spełnia AAL2 w całości (ADR 0003 pkt 1).
2. NIST pkt 5.1 wymaga identyfikatora sesji w treści żądań POST i PUT; ADR 0001 pkt 4 robi z tokenu opcję obok
   `CrossOriginProtection`. Rozstrzygnięte: token włączony domyślnie (ADR 0003 pkt 2).
3. ASVS V6.2.8 wymaga weryfikacji hasła „dokładnie tak, jak otrzymano”, a NIST pkt 3.1.1.2 zaleca normalizację NFC.
   Rozstrzygnięte: bez normalizacji domyślnie, NFC jako opcja (ADR 0003 pkt 3).
5. ASVS V6.2.4 mówi o co najmniej 3000 najczęstszych haseł „zgodnych z polityką”. Osadzona lista ma 10 000 haseł
   o długości co najmniej 8 znaków (najniższa długość polityki, konto z drugim składnikiem). Przy minimum 15 znaków
   (hasło jako jedyny składnik) pasuje do niej tylko 10 pozycji, bo wśród 100 000 najczęstszych haseł źródła tak
   długich jest 72: lista częstości o takiej długości nie istnieje, a ochronę daje wtedy sama długość. Stan
   z etapu 2 (2026-12-01).
4. ASVS V6.5.5 ogranicza czas życia kodu TOTP do 30 s. Okres kodu to 30 s, ale okno ±1 okres (ADR 0001 pkt 6,
   RFC 6238 pkt 5.2: najwyżej jeden okres na opóźnienie; NIST pkt 3.1.4.2: czas życia obejmuje odchyłkę zegara
   w obie strony, opóźnienie sieci i wpisywanie) przyjmuje kod do 90 s od początku jego okresu. Biblioteka ma
   okno konfigurowalne, domyślnie ±1 według ADR 0001; ścisłe odczytanie ASVS to okno zerowe (`TOTPWindow: -1`).
   Wartość domyślną ±1 przyjął ADR 0007 (2026-12-09).
5. NIST wymaga „zatwierdzonej kryptografii” (pkt 2.1.2, 2.2.2), a schemat haszowania haseł z SP 800-132 tylko zaleca
   (pkt 3.1.1.2); Argon2id nie jest schematem z SP 800-132. Odbiorca, który musi wykazać zgodność z FIPS, dostaje to
   jako zastrzeżenie w dokumentacji (etap 1).
6. Kody zapasowe są w mapie zarazem sekretami lookup (pkt 3.1.2, składnik przy logowaniu) i zapisanymi kodami
   odzyskiwania (pkt 4.2.1.1); etap 6 rozstrzyga, którą rolę pełnią, bo wymagania się różnią.
7. NIST pkt 4.6 wymaga co najmniej dwóch adresów powiadomień na konto; ADR 0001 zna jeden adres e-mail. Na razie
   po stronie wywołującego (`CR-006`).
8. NIST pkt 3.1.1.2 zaleca (SHOULD) dodatkową operację z tajnym kluczem trzymanym poza bazą („pieprz”,
   `STD-078`). Wersja 1 jej nie ma; odstępstwo od zalecenia zapisuje ADR 0010 (2026-12-11).
9. Rozdział ASVS V3.4 (nagłówki bezpieczeństwa przeglądarki) jest poza zakresem K1. Cztery jego punkty
   (`STD-115`–`STD-118`) są w mapie tylko po to, żeby obowiązek aplikacji `CR-020` miał odsyłacz do normy
   (ADR 0011, 2026-12-11); pozostałych punktów V3.4 mapa nie obejmuje.

## Mapa

| Id | Punkt | Treść (skrót) | Realizacja |
|---|---|---|---|
| STD-001 | ASVS V3.3.1 | ciasteczka mają `Secure`, a bez przedrostka `__Host-` przedrostek `__Secure-` | SES-002 |
| STD-002 | ASVS V3.3.2 | `SameSite` ustawione stosownie do celu ciasteczka | SES-002 |
| STD-003 | ASVS V3.3.3 | przedrostek `__Host-`, chyba że ciasteczko ma być współdzielone między hostami | SES-002 |
| STD-004 | ASVS V3.3.4 | ciasteczko niedostępne dla skryptów ma `HttpOnly`, a jego wartość trafia do klienta tylko przez `Set-Cookie` | SES-002 |
| STD-005 | ASVS V3.5.1 | żądania do funkcji wrażliwych, które nie polegają na CORS preflight, są sprawdzane co do pochodzenia (token albo dodatkowy nagłówek) | CSRF-001, CSRF-003 |
| STD-006 | ASVS V3.5.2 | gdy aplikacja polega na CORS preflight, funkcji nie da się wywołać żądaniem bez preflight | CSRF-001, CR-016 |
| STD-007 | ASVS V3.5.3 | funkcje wrażliwe tylko metodami innymi niż bezpieczne albo ścisła kontrola nagłówków `Sec-Fetch-*` | CSRF-001, CSRF-002, CR-016 |
| STD-008 | ASVS V6.1.1 | dokumentacja opisuje ograniczanie prób, ochronę przed automatami i przed złośliwym blokowaniem kont | THR-007, CR-009 |
| STD-009 | ASVS V6.1.2 | udokumentowana lista słów kontekstowych zakazanych w hasłach | CR-010 |
| STD-010 | ASVS V6.1.3 | wszystkie ścieżki uwierzytelniania udokumentowane razem z ich zabezpieczeniami i siłą | CR-009 |
| STD-011 | ASVS V6.2.1 | hasło co najmniej 8 znaków (zalecane 15) | PWD-005 |
| STD-012 | ASVS V6.2.2 | użytkownik może zmienić hasło | PWD-010 |
| STD-013 | ASVS V6.2.3 | zmiana hasła wymaga hasła bieżącego i nowego | PWD-010 |
| STD-014 | ASVS V6.2.4 | hasło sprawdzane z listą co najmniej 3000 najczęstszych haseł zgodnych z polityką | PWD-008 |
| STD-015 | ASVS V6.2.5 | dowolny skład hasła, bez reguł co do rodzajów znaków | PWD-007 |
| STD-016 | ASVS V6.2.6 | pole hasła `type=password`; wolno dać podgląd | CR-002 |
| STD-017 | ASVS V6.2.7 | wklejanie, pomocnicy przeglądarki i menedżery haseł dozwolone | CR-002 |
| STD-018 | ASVS V6.2.8 | hasło weryfikowane dokładnie tak, jak otrzymano, bez obcinania i zmiany wielkości liter | PWD-006, PWD-007 |
| STD-019 | ASVS V6.2.9 | dozwolone hasła co najmniej 64 znaków | PWD-006 |
| STD-020 | ASVS V6.2.10 | hasło ważne do kompromitacji albo zmiany przez użytkownika; bez okresowej rotacji | PWD-009 |
| STD-021 | ASVS V6.2.11 | lista słów kontekstowych jest używana przy ustawianiu hasła | PWD-008, CR-010 |
| STD-022 | ASVS V6.2.12 | hasło sprawdzane ze zbiorem haseł wyciekłych | PWD-008, CR-018 |
| STD-023 | ASVS V6.3.1 | zabezpieczenia przed credential stuffing i zgadywaniem haseł wdrożone zgodnie z dokumentacją | THR-001, THR-002, THR-006 |
| STD-024 | ASVS V6.3.2 | brak kont domyślnych (`root`, `admin`, `sa`) albo są wyłączone | ACC-007, CR-008 |
| STD-025 | ASVS V6.3.3 | dostęp wymaga uwierzytelnienia wieloskładnikowego albo połączenia składników jednoskładnikowych | MFA-009, MFA-010, CR-009 |
| STD-026 | ASVS V6.3.4 | nie ma nieudokumentowanych ścieżek uwierzytelniania; siła egzekwowana jednolicie | CR-009 |
| STD-027 | ASVS V6.4.1 | hasła początkowe i kody aktywacyjne: losowe, zgodne z polityką, wygasają, nie stają się hasłem trwałym | RST-005 |
| STD-028 | ASVS V6.4.2 | brak podpowiedzi do hasła i pytań bezpieczeństwa | PWD-013 |
| STD-029 | ASVS V6.4.3 | bezpieczny reset zapomnianego hasła, który nie omija włączonego drugiego składnika | RST-001, RST-003 |
| STD-030 | ASVS V6.4.4 | po utracie drugiego składnika potwierdzenie tożsamości na poziomie jak przy nadaniu | MFA-007, CR-007 |
| STD-031 | ASVS V6.5.1 | kody jednorazowe (lookup, out-of-band, TOTP) działają tylko raz | MFA-004, MFA-006 |
| STD-032 | ASVS V6.5.2 | sekrety lookup poniżej 112 bitów entropii przechowywane jako skrót funkcją haszowania haseł z solą | MFA-006 |
| STD-033 | ASVS V6.5.3 | sekrety lookup, kody out-of-band i ziarna TOTP z generatora kryptograficznego | MFA-002, MFA-006, SAFE-008 |
| STD-034 | ASVS V6.5.4 | sekrety lookup i kody out-of-band mają co najmniej 20 bitów entropii | MFA-006 |
| STD-035 | ASVS V6.5.5 | kody out-of-band i TOTP mają określony czas życia (out-of-band najwyżej 10 min, TOTP najwyżej 30 s) | MFA-003 |
| STD-036 | ASVS V6.6.1 | hasła jednorazowe przez telefon i SMS tylko przy zweryfikowanym numerze i obok silniejszych metod | CR-019 |
| STD-037 | ASVS V6.6.2 | żądania i kody out-of-band związane z pierwotnym żądaniem uwierzytelnienia | RST-001, CR-019 |
| STD-038 | ASVS V6.6.3 | mechanizm out-of-band oparty na kodzie chroniony ograniczaniem prób | RST-006, CR-019 |
| STD-039 | ASVS V6.8.1 | przy wielu dostawcach tożsamości nie da się podszyć przez innego dostawcę | CR-019 |
| STD-040 | ASVS V6.8.2 | podpisy asercji (JWT, SAML) zawsze sprawdzane | CR-019 |
| STD-041 | ASVS V6.8.3 | asercje SAML przetwarzane jednorazowo | CR-019 |
| STD-042 | ASVS V6.8.4 | siła, metoda i świeżość uwierzytelnienia u dostawcy tożsamości sprawdzane z danych dostawcy | CR-019 |
| STD-043 | ASVS V7.1.1 | udokumentowane limity bezczynności i bezwzględny, z uzasadnieniem odstępstw od NIST SP 800-63B | CR-009 |
| STD-044 | ASVS V7.1.2 | udokumentowana liczba równoległych sesji konta i zachowanie po jej osiągnięciu | SES-010, CR-009 |
| STD-045 | ASVS V7.1.3 | udokumentowane systemy sesji w federacji (SSO) i koordynacja ich czasu życia | CR-019 |
| STD-046 | ASVS V7.2.1 | token sesji weryfikowany zawsze przez zaufaną usługę po stronie serwera | SES-012 |
| STD-047 | ASVS V7.2.2 | tokeny sesji generowane dynamicznie, nie statyczne klucze | SES-001 |
| STD-048 | ASVS V7.2.3 | tokeny referencyjne unikalne, z generatora kryptograficznego, co najmniej 128 bitów entropii | SES-001 |
| STD-049 | ASVS V7.2.4 | nowy token sesji po uwierzytelnieniu i ponownym uwierzytelnieniu; stary zakończony | SES-005, REA-005 |
| STD-050 | ASVS V7.3.1 | limit bezczynności wymuszający ponowne uwierzytelnienie | SES-003 |
| STD-051 | ASVS V7.3.2 | bezwzględny limit czasu życia sesji | SES-004 |
| STD-052 | ASVS V7.4.1 | zakończona sesja (wylogowanie, wygaśnięcie) nie daje się dalej używać; unieważnienie po stronie serwera | SES-006, SES-012 |
| STD-053 | ASVS V7.4.2 | wszystkie sesje kończone, gdy konto jest wyłączane albo usuwane | ACC-006 |
| STD-054 | ASVS V7.4.3 | po zmianie albo usunięciu składnika uwierzytelniania możliwość zakończenia pozostałych sesji | SES-011 |
| STD-055 | ASVS V7.4.4 | łatwo dostępne wylogowanie na każdej stronie wymagającej uwierzytelnienia | CR-003 |
| STD-056 | ASVS V7.4.5 | administrator może zakończyć sesje jednego użytkownika albo wszystkich | SES-008 |
| STD-057 | ASVS V7.5.1 | pełne ponowne uwierzytelnienie przed zmianą danych wpływających na uwierzytelnianie (e-mail, telefon, MFA, odzyskiwanie) | REA-004, ACC-004 |
| STD-058 | ASVS V7.5.2 | użytkownik widzi aktywne sesje i może je zakończyć po ponownym uwierzytelnieniu co najmniej jednym składnikiem | SES-007, REA-004 |
| STD-059 | ASVS V7.6.1 | czas życia i kończenie sesji między aplikacją a dostawcą tożsamości zgodne z dokumentacją | CR-019 |
| STD-060 | ASVS V7.6.2 | utworzenie sesji wymaga zgody albo jawnego działania użytkownika | SES-005, CR-019 |
| STD-061 | ASVS V11.4.2 | hasła przechowywane funkcją wyprowadzania klucza o dużym koszcie obliczeń, z parametrami według bieżących zaleceń | PWD-001, PWD-012 |
| STD-062 | NIST 63B §2.1.1 | AAL1: dozwolone rodzaje składników (m.in. hasło, lookup, OTP) | PWD-001, MFA-001 |
| STD-063 | NIST 63B §2.1.2 | AAL1: zatwierdzona kryptografia; kanał chroniony i uwierzytelniony | MFA-001, CR-001 |
| STD-064 | NIST 63B §2.1.3 | AAL1: okresowe ponowne uwierzytelnienie, określony limit bezwzględny (zalecane najwyżej 30 dni) | SES-004 |
| STD-065 | NIST 63B §2.2.1 | AAL2: składnik wieloskładnikowy albo hasło ze składnikiem fizycznym (lookup, OTP, out-of-band, kryptograficzny) | MFA-009 |
| STD-066 | NIST 63B §2.2.2 | AAL2: zatwierdzona kryptografia, kanał chroniony, co najmniej jeden składnik odporny na powtórzenie; weryfikator oferuje opcję odporną na phishing | MFA-004, CR-001, CR-013 |
| STD-067 | NIST 63B §2.2.3 | AAL2: limit bezwzględny (zalecane najwyżej 24 h), limit bezczynności (zalecane najwyżej 1 h); po bezczynności wolno ponownie uwierzytelnić samym hasłem | SES-003, SES-004, REA-001 |
| STD-068 | NIST 63B §2.4.1 | środki bezpieczeństwa z poziomu bazowego „moderate” SP 800-53 albo równoważnej normy | CR-017 |
| STD-069 | NIST 63B §2.4.2 | polityka przechowywania zapisów | CR-017 |
| STD-070 | NIST 63B §2.4.3 | wymagania prywatności (ocena ryzyka, ograniczenie użycia danych) | CR-017 |
| STD-071 | NIST 63B §2.4.4 | obsługa skarg i problemów użytkowników | CR-017 |
| STD-072 | NIST 63B §3.1.1.1 | hasło wybiera użytkownik albo jest losowe; odrzucone z listy zakazanych wymaga innego; bez innych reguł składu | PWD-007, PWD-008 |
| STD-073 | NIST 63B §3.1.1.2 [długość] | co najmniej 15 znaków dla hasła jako jedynego składnika, co najmniej 8 przy uwierzytelnianiu wieloskładnikowym; zalecane maksimum co najmniej 64; punkt kodowy liczony jako jeden znak; całe hasło weryfikowane | PWD-005, PWD-006 |
| STD-074 | NIST 63B §3.1.1.2 [skład i zmiana] | bez reguł składu; bez okresowej zmiany, wymuszona zmiana przy dowodzie kompromitacji; bez podpowiedzi i pytań bezpieczeństwa; zalecana normalizacja NFC | PWD-007, PWD-009, PWD-013 |
| STD-075 | NIST 63B §3.1.1.2 [lista zakazanych] | porównanie całego hasła z listą haseł popularnych, oczekiwanych i wyciekłych; odrzucenie z podaniem przyczyny; wskazówki wyboru silnego hasła | PWD-008, CR-002 |
| STD-076 | NIST 63B §3.1.1.2 [formularz] | menedżery haseł i autouzupełnianie dozwolone; zalecane wklejanie i podgląd hasła; hasło przesyłane kanałem chronionym | CR-001, CR-002 |
| STD-077 | NIST 63B §3.1.1.2 [ograniczanie prób] | ograniczenie liczby nieudanych prób na koncie | THR-001 |
| STD-078 | NIST 63B §3.1.1.2 [przechowywanie] | skrót z solą funkcją haszowania haseł; sól co najmniej 32 bity; sól i skrót zapisane dla każdego hasła; zalecany zapis schematu i kosztu; zalecana dodatkowa operacja z tajnym kluczem (nie w wersji 1, ADR 0010) | PWD-001, PWD-002, PWD-003, PWD-004, PWD-015 |
| STD-079 | NIST 63B §3.1.2.1 | sekrety lookup: z zatwierdzonego generatora, wydawane w sesji AAL2 kanałem chronionym, co najmniej 6 cyfr dziesiętnych | MFA-006 |
| STD-080 | NIST 63B §3.1.2.2 | sekrety lookup: użycie jednorazowe; przechowywane jako skrót (poniżej 112 bitów: z solą, funkcją haszowania haseł); ograniczanie prób | MFA-006, THR-006 |
| STD-081 | NIST 63B §3.1.4.1 | OTP: klucz co najmniej 112 bitów; nonce oparty na zegarze zmienia się co najmniej raz na 2 min | MFA-001, MFA-002 |
| STD-082 | NIST 63B §3.1.4.2 | OTP po stronie weryfikatora: klucze chronione przed ujawnieniem; kod przyjmowany raz; określony czas życia TOTP; ograniczanie prób | MFA-003, MFA-004, MFA-008, THR-006, CR-005, CR-015 |
| STD-083 | NIST 63B §3.2.1 | składniki fizyczne: instrukcje ochrony dla użytkownika; unieważnienie od razu po zgłoszeniu utraty | MFA-007, CR-012 |
| STD-084 | NIST 63B §3.2.2 | najwyżej 100 kolejnych nieudanych prób jednym składnikiem na koncie, potem wyłączenie składnika; dozwolone narastające opóźnienie; zerowanie po sukcesie | THR-001, THR-003, THR-004 |
| STD-085 | NIST 63B §3.2.5 | odporność na phishing (wiązanie z kanałem albo z nazwą weryfikatora) | CR-013 |
| STD-086 | NIST 63B §3.2.7 | odporność na powtórzenie: OTP i sekrety lookup tak, hasło nie | MFA-004 |
| STD-087 | NIST 63B §3.2.8 | zamiar uwierzytelnienia: jawne działanie użytkownika przy każdym uwierzytelnieniu | MFA-009 |
| STD-088 | NIST 63B §3.2.12 | wartości losowe z zatwierdzonego generatora o sile co najmniej 112 bitów | SAFE-008 |
| STD-089 | NIST 63B §4.1 | zapis wszystkich składników związanych z kontem, z datą i czasem zdarzeń ich cyklu życia | MFA-005, EVT-004, CR-004 |
| STD-090 | NIST 63B §4.1.2.1 | dodanie składnika wymaga uwierzytelnienia na odpowiednim AAL i powiadomienia użytkownika niezależnym kanałem | MFA-005, EVT-005, CR-006 |
| STD-091 | NIST 63B §4.1.3 | składnik dostarczony przez użytkownika (aplikacja TOTP) wiązany jak składnik dodatkowy | MFA-005 |
| STD-092 | NIST 63B §4.2.1 | odzyskiwanie konta jedną z uznanych metod; inne metody na podstawie udokumentowanej analizy ryzyka | RST-001, RST-005, CR-007 |
| STD-093 | NIST 63B §4.2.1.1 | zapisane kody odzyskiwania: co najmniej 64 bity, przechowywane jako skrót, jednorazowe, z ograniczaniem prób | MFA-006 |
| STD-094 | NIST 63B §4.2.1.2 | wysyłane kody odzyskiwania: co najmniej 6 cyfr z zatwierdzonego generatora; ważne najwyżej 24 h (e-mail); ograniczanie prób; adres odzyskiwania zweryfikowany | RST-001, RST-006, CR-006 |
| STD-095 | NIST 63B §4.2.2.1 | konto bez potwierdzonej tożsamości: odzyskanie kodem zapisanym, wysłanym albo przez kontakt | RST-001 |
| STD-096 | NIST 63B §4.2.2.2 | odzyskanie konta AAL2: dwa kody różnymi metodami albo jeden kod i składnik jednoskładnikowy, albo ponowne potwierdzenie tożsamości | RST-003, CR-007 |
| STD-097 | NIST 63B §4.2.3 | odzyskanie konta zawsze powoduje powiadomienie użytkownika | RST-004, CR-006 |
| STD-098 | NIST 63B §4.3 | utrata, kradzież, kompromitacja: szybkie zawieszenie albo unieważnienie składnika | MFA-007, PWD-009, CR-012 |
| STD-099 | NIST 63B §4.4 | składnik po upływie ważności nie działa | PWD-009, RST-005 |
| STD-100 | NIST 63B §4.5 | unieważnienie składników, gdy konto przestaje istnieć, na prośbę użytkownika albo po kompromitacji | ACC-006, MFA-007 |
| STD-101 | NIST 63B §4.6 | powiadomienia o zdarzeniach konta: co najmniej dwa adresy powiadomień, jasna instrukcja dla odbiorcy | EVT-005, CR-006 |
| STD-102 | NIST 63B §5.1 | sekret sesji: tworzony po uwierzytelnieniu, z zatwierdzonego generatora, co najmniej 64 bity, unieważniany przy wylogowaniu, tylko kanałem chronionym, wygasa; AAL sesji nie wyższy niż zdarzenia; treść POST i PUT zawiera identyfikator sesji sprawdzany przeciw CSRF | SES-001, SES-005, SES-006, SES-009, CSRF-003, CR-001 |
| STD-103 | NIST 63B §5.1.1 | ciasteczka sesji: tylko HTTPS, najwęższy host i ścieżka; zalecane `HttpOnly`, `__Host-`, `SameSite`; bez danych osobowych | SES-002 |
| STD-104 | NIST 63B §5.2 | limit bezwzględny i limit bezczynności kończą sesję; aktywność przesuwa limit bezczynności, ponowne uwierzytelnienie oba; limity udokumentowane | SES-003, SES-004, REA-005, CR-009, CR-015 |
| STD-105 | NIST 63B §5.3 | monitorowanie sesji (opcjonalne) objęte oceną ryzyka prywatności | CR-017 |
| STD-106 | Part 11 §11.300(a) | niepowtarzalność każdej pary identyfikator i hasło | ACC-001, ACC-002, CR-008 |
| STD-107 | Part 11 §11.300(b) | okresowa kontrola, wycofywanie i zmiana identyfikatorów i haseł (np. starzenie haseł) | PWD-009, ACC-003, CR-011 |
| STD-108 | Part 11 §11.300(c) | postępowanie przy utracie: unieważnienie zgubionych albo skompromitowanych tokenów i kart, kontrolowane wydanie zastępczych | MFA-007, CR-012 |
| STD-109 | Part 11 §11.300(d) | zabezpieczenia transakcji przeciw nieuprawnionemu użyciu haseł i identyfikatorów; wykrycie i pilne zgłoszenie prób do komórki bezpieczeństwa | THR-001, THR-002, EVT-002, EVT-004, CR-004 |
| STD-110 | Part 11 §11.300(e) | wstępne i okresowe testy urządzeń i tokenów | CR-012 |
| STD-111 | Aneks 11 pkt 12.1 | fizyczne i logiczne środki ograniczające dostęp do systemu do osób upoważnionych | MFA-009, THR-001, CR-014 |
| STD-112 | Aneks 11 pkt 12.2 | zakres zabezpieczeń zależny od krytyczności systemu | MFA-010, CR-009 |
| STD-113 | Aneks 11 pkt 12.3 | nadanie, zmiana i odebranie uprawnień dostępu są rejestrowane | ACC-003, EVT-004, CR-004 |
| STD-114 | Aneks 11 pkt 12.4 | system zapisuje tożsamość osoby wprowadzającej, zmieniającej, potwierdzającej albo usuwającej dane, z datą i czasem | ACC-001, SES-009, EVT-001, CR-004 |
| STD-115 | ASVS V3.4.1 | nagłówek `Strict-Transport-Security` we wszystkich odpowiedziach, co najmniej rok | CR-020 |
| STD-116 | ASVS V3.4.3 | nagłówek `Content-Security-Policy` ograniczający ładowane i wykonywane zasoby | CR-020 |
| STD-117 | ASVS V3.4.4 | nagłówek `X-Content-Type-Options: nosniff` we wszystkich odpowiedziach | CR-020 |
| STD-118 | ASVS V3.4.5 | polityka `Referrer-Policy` chroniąca przed wyciekiem danych w nagłówku `Referer` | CR-020 |
