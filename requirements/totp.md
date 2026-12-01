# Wymagania: drugi składnik

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z RFC 4226, RFC 6238, opisem Key Uri Format, NIST SP 800-63B-4 pkt 3.1.2
i 3.1.4 oraz ASVS V6.5 na początku etapu 6.

| Id | Wymaganie |
|---|---|
| MFA-001 | HOTP i TOTP są zgodne z RFC 4226 i RFC 6238 (wszystkie wartości testowe z dodatków D i B): domyślnie HMAC-SHA-1, 6 cyfr, krok 30 s; opcje SHA-256 i 8 cyfr. |
| MFA-002 | Sekret TOTP ma co najmniej 160 bitów z `crypto/rand`; adres `otpauth://` do zapisu w aplikacji jest budowany i czytany według Key Uri Format. |
| MFA-003 | Kod jest sprawdzany względem zegara serwera (interfejs zegara) w oknie ±1 krok; kod spoza okna jest odrzucany. |
| MFA-004 | Kod TOTP jest przyjmowany najwyżej raz: magazyn pamięta ostatni przyjęty krok, a kod z tego samego albo wcześniejszego kroku jest odrzucany. |
| MFA-005 | Włączenie TOTP wymaga świeżego ponownego uwierzytelnienia i potwierdzenia poprawnym kodem, zanim składnik zacznie obowiązywać; emituje zdarzenie z czasem. |
| MFA-006 | Kody zapasowe powstają z `crypto/rand`, mają co najmniej 64 bity, są wydawane tylko w sesji uwierzytelnionej wszystkimi składnikami, przechowywane jako skróty z solą liczone funkcją haszowania haseł i działają jeden raz. |
| MFA-007 | Wyłączenie i wymiana TOTP wymagają świeżego ponownego uwierzytelnienia; administrator może usunąć składnik konta (utrata urządzenia). Każda z tych operacji emituje zdarzenie i unieważnia stare kody zapasowe. |
| MFA-008 | Sekret TOTP trafia do magazynu przez interfejs, który pozwala wywołującemu go zaszyfrować; biblioteka nie zapisuje go nigdzie indziej i nie zwraca po zakończeniu zapisu. |
| MFA-009 | Logowanie na konto z włączonym TOTP wymaga hasła i kodu (TOTP albo zapasowego); sesja powstaje dopiero po obu. |
| MFA-010 | Polityka „drugi składnik wymagany” jest opcją: konto bez TOTP po zalogowaniu hasłem może wtedy tylko zapisać TOTP. |
