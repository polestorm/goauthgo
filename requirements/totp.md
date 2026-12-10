# Wymagania: drugi składnik

Status: przyjęte

Przyjęte w etapie 6 (2026-12-07) po przeglądzie z tekstem RFC 4226, RFC 6238, NIST SP 800-63B-4 pkt 3.1.2.2
i 3.1.4.2 oraz ASVS 5.0.0 V6.5 (brzmienie sprawdzone 2026-12-07). Zdarzenia dla ścieżki audytu, o których
mówiły szkice `MFA-005` i `MFA-007`, należą do `EVT` (etap 7).

| Id | Wymaganie |
|---|---|
| MFA-001 | HOTP i TOTP są zgodne z RFC 4226 i RFC 6238: wszystkie wartości testowe z dodatku D RFC 4226 i dodatku B RFC 6238 (SHA-1, SHA-256, SHA-512), wycięte z pobranych tekstów. Domyślnie HMAC-SHA-1, 6 cyfr, okres 30 s; opcje SHA-256, SHA-512, 8 cyfr i okres 15–120 s. |
| MFA-002 | Sekret TOTP ma 160 bitów z `crypto/rand`; adres `otpauth://` do zapisu w aplikacji jest budowany i czytany według Key Uri Format, a odczyt adresu zbudowanego przez bibliotekę daje ten sam klucz. Parser odrzuca stałym kodem klucze HOTP, nieznane algorytmy, parametry poza granicami, powtórzone parametry, sekret spoza Base32 oraz nazwy dłuższe niż 255 bajtów i sekret dłuższy niż 128 bajtów; takich kluczy biblioteka też nie zapisuje. |
| MFA-003 | Kod jest sprawdzany względem zegara serwera (zegar podaje konfiguracja) w oknie o konfigurowalnej szerokości: domyślnie bieżący okres i po jednym w obie strony, opcjonalnie tylko bieżący; kod spoza okna jest odrzucany. Wszystkie okresy okna są porównywane w czasie stałym. |
| MFA-004 | Kod TOTP jest przyjmowany najwyżej raz: magazyn pamięta okres ostatnio przyjętego kodu i zapisuje nowy tylko wtedy, gdy jest późniejszy, także przy równoczesnych żądaniach; kod z tego samego albo wcześniejszego okresu jest odrzucany tak samo jak błędny. |
| MFA-005 | Zapis generatora wymaga sesji, w której użytkownik uwierzytelnił się niedawno (domyślnie do 10 minut), i potwierdzenia poprawnym kodem, zanim składnik zacznie obowiązywać; niepotwierdzony generator nie zmienia logowania. Po potwierdzeniu sesja dostaje nowy token i sposób `password+totp`. |
| MFA-006 | Kody zapasowe powstają z `crypto/rand`, mają 120 bitów (24 znaki Base32 w sześciu grupach), jest ich dziesięć na konto, są przechowywane wyłącznie jako skróty SHA-256 związane z kontem (od 112 bitów normy dopuszczają zwykły skrót) i działają jeden raz, także przy równoczesnych żądaniach. Pierwszy zestaw powstaje przy potwierdzeniu generatora; nowy zestaw, który unieważnia stary, wymaga niedawnej sesji zaczętej hasłem i kodem jednorazowym. |
| MFA-007 | Wyłączenie generatora wymaga niedawnego uwierzytelnienia; administrator może usunąć składnik konta (utrata urządzenia). Obie operacje usuwają kody zapasowe i liczniki prób składnika. Wymiana generatora to wyłączenie i ponowny zapis. |
| MFA-008 | Sekret TOTP trafia do magazynu przez parę funkcji wywołującego (`Seal`, `Open`), która pozwala go zaszyfrować kluczem spoza bazy; biblioteka zwraca sekret tylko raz, przy zapisie generatora, i nie umieszcza go w błędach. |
| MFA-009 | Logowanie na konto z potwierdzonym generatorem wymaga hasła i kodu (jednorazowego albo zapasowego) w jednym wywołaniu; sesja powstaje dopiero po obu i zapisuje sposób `password+totp` albo `password+backup`. Przy złym haśle kod nie jest sprawdzany ani zużywany. |

Status: przyjęte

Przyjęte w etapie 9 (2026-12-10).

| Id | Wymaganie |
|---|---|
| MFA-010 | Polityka „drugi składnik wymagany” jest opcją (`flow.Config.RequireSecondFactor`): konto bez generatora loguje się hasłem, ale jego sesja może tylko zapisać i potwierdzić generator, uwierzytelnić się ponownie i wylogować; pozostałe operacje odmawiają stałym kodem, a aplikacja rozpoznaje taką sesję przez `EnrollmentRequired`. Właściciel nie może wtedy wyłączyć generatora; administrator może go usunąć. |
